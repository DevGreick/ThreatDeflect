import logging
import os
import re
from pathlib import Path
from typing import List, Dict, Any, Callable, Optional, Set, Tuple
from urllib.parse import urlsplit, urlunsplit
from concurrent.futures import Future
from contextlib import suppress

from threatdeflect.api.api_client import AI_REFUSAL_PREFIX, ApiClient
from threatdeflect.core.cancellation import (
    CancelCheck,
    InterruptedException,
    cancellable_executor,
    iter_completed,
    raise_if_cancelled,
    run_cancellable,
)
from threatdeflect.core.report_generator import ReportGenerator
from threatdeflect.core.repository_analyzer import RepositoryAnalyzer
from threatdeflect.core.sarif import files_left_out
from threatdeflect.utils.utils import classify_targets, calculate_sha256
from threatdeflect.core.prompt_builder import build_dossier_prompt, build_triage_prompt
from threatdeflect.core.cache_manager import CacheManager

ProgressCallback = Optional[Callable[[int, int], None]]
LogCallback = Optional[Callable[[str], None]]

class AnalysisError(Exception):
    pass

class NoValidTargetsError(AnalysisError):
    pass

class ReportWriteError(AnalysisError):
    def __init__(self, results: Dict[str, Any]) -> None:
        super().__init__("Falha ao gravar o relatório.")
        self.results = results

class AiSummaryError(AnalysisError):
    def __init__(self, code: str, models: Optional[List[str]] = None, detail: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.models: List[str] = list(models or [])
        self.detail = detail

MODEL_LIST_ERRORS: Dict[str, str] = {
    "Erro: Endpoint não configurado": "endpoint_missing",
    "Erro: Endpoint deve ser localhost": "endpoint_not_local",
    "Ollama não encontrado": "unreachable",
}
AI_ANSWER_ERRORS: Dict[str, str] = {
    "Erro configuração IA": "endpoint_missing",
    "Erro: Endpoint deve ser localhost": "endpoint_not_local",
    "Erro: Timeout na IA": "timeout",
    "Erro ao contatar IA": "unreachable",
}
AI_ERROR_TEXT: Dict[str, str] = {
    "no_analysis": "Nenhuma análise executada.",
    "endpoint_missing": "Endpoint do Ollama não configurado.",
    "endpoint_not_local": "O endpoint do Ollama precisa ser local (localhost).",
    "unreachable": "Não foi possível contatar o Ollama.",
    "timeout": "O Ollama não respondeu a tempo.",
    "model_missing": "Modelo não encontrado no Ollama.",
    "empty_answer": "O modelo não devolveu um resumo.",
    "refused": "O Ollama recusou o pedido.",
}

def _log_message(message: str, log_callback: LogCallback) -> None:
    if log_callback:
        log_callback(message)
    logging.info(message)

def _write_report(reporter: ReportGenerator, output_path: Path, results: Dict[str, Any]) -> None:
    pending_path = output_path.with_name(f".{output_path.stem}.{os.getpid()}.tmp{output_path.suffix}")
    try:
        reporter.generate_excel(str(pending_path))
        if pending_path.exists():
            os.replace(pending_path, output_path)
    except Exception as exc:
        logging.error(f"Relatório não gravado em {output_path}: {exc}")
        raise ReportWriteError(results) from exc
    finally:
        with suppress(OSError):
            pending_path.unlink(missing_ok=True)

def _failure_reason(exc: BaseException) -> str:
    return f"Falha inesperada na análise ({type(exc).__name__})"

def _failed_repository(repo_url: str, reason: str) -> Dict[str, Any]:
    return {
        "url": repo_url, "risk_score": 0, "findings": [], "review": [],
        "notes": [f"Repositório não analisado: {reason}"], "error": reason,
    }

REJECTED_TARGETS_LISTED = 20


def _report_rejected_targets(rejected: List[str], log_callback: LogCallback) -> None:
    for line in rejected[:REJECTED_TARGETS_LISTED]:
        _log_message(f"Entrada ignorada (não é IP nem URL): {line}", log_callback)
    if len(rejected) > REJECTED_TARGETS_LISTED:
        _log_message(
            f"Mais {len(rejected) - REJECTED_TARGETS_LISTED} entradas ignoradas pelo mesmo motivo.", log_callback
        )


def run_ioc_analysis(
    targets_text: str,
    output_path: Path,
    log_callback: LogCallback = None,
    progress_callback: ProgressCallback = None,
    cancel_check: CancelCheck = None,
) -> Dict[str, Any]:
    api_client = ApiClient()
    ips, urls, rejected = classify_targets(targets_text)
    _report_rejected_targets(rejected, log_callback)
    if not ips and not urls:
        _log_message("Nenhum alvo válido encontrado.", log_callback)
        raise NoValidTargetsError("Nenhum alvo válido.")

    all_ip_results: Dict[str, Any] = {}
    all_url_results: Dict[str, Any] = {}
    total_targets = len(ips) + len(urls)
    processed_count = 0
    if progress_callback:
        progress_callback(0, total_targets)

    try:
        raise_if_cancelled(cancel_check)
        with cancellable_executor(max_workers=10) as executor:
            if ips:
                _log_message(f"Enviando {len(ips)} IPs...", log_callback)
                future_to_ip: Dict[Future[Any], str] = {executor.submit(api_client.check_ip_multi, ip): ip for ip in ips}
                for future in iter_completed(future_to_ip, cancel_check):
                    ip = future_to_ip[future]
                    try:
                        all_ip_results[ip] = future.result()
                        _log_message(f"Resultados IP {ip} recebidos.", log_callback)
                    except Exception as exc:
                        logging.error(f"Erro no IP {ip}: {exc}")
                        all_ip_results[ip] = {"error": _failure_reason(exc)}
                    processed_count += 1
                    if progress_callback:
                        progress_callback(processed_count, total_targets)

            if urls:
                _log_message(f"Enviando {len(urls)} URLs...", log_callback)
                future_to_url: Dict[Future[Any], str] = {executor.submit(api_client.check_url_multi, url): url for url in urls}
                for future in iter_completed(future_to_url, cancel_check):
                    url = future_to_url[future]
                    try:
                        all_url_results[url] = future.result()
                        _log_message(f"Resultados URL {url} recebidos.", log_callback)
                    except Exception as exc:
                        logging.error(f"Erro na URL {url}: {exc}")
                        all_url_results[url] = {"error": _failure_reason(exc)}
                    processed_count += 1
                    if progress_callback:
                        progress_callback(processed_count, total_targets)

        raise_if_cancelled(cancel_check)
        results = {'ips': all_ip_results, 'urls': all_url_results}
        reporter = ReportGenerator(ip_results=all_ip_results, url_results=all_url_results)
        _write_report(reporter, output_path, results)
        return results
    except InterruptedException:
        _log_message("Cancelado.", log_callback)
        raise 
    except ReportWriteError:
        raise
    except Exception as e:
        logging.error(f"ERRO IOCs: {e}")
        raise AnalysisError("Falha na análise de IOCs.") from e

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
EMBEDDING_MODEL_HINTS = ("embed", "minilm", "bge-")
LOCAL_SUMMARY_REASONS: Dict[str, str] = {
    "endpoint_missing": "Ollama não configurado",
    "endpoint_not_local": "o endpoint do Ollama precisa ser localhost",
    "unreachable": "Ollama inacessível",
    "timeout": "o Ollama não respondeu a tempo",
    "model_missing": "nenhum modelo de texto disponível no Ollama",
    "empty_answer": "o modelo não devolveu um resumo",
    "refused": "o Ollama recusou o pedido",
}


def _coverage_lines(repo_results: List[Dict[str, Any]]) -> List[str]:
    failed_count = sum(1 for repo in repo_results if repo.get("error"))
    left_out = sum(files_left_out(repo) for repo in repo_results)
    lines: List[str] = []
    if failed_count:
        lines.append(f"{failed_count} repositório(s) não puderam ser analisados.")
    if left_out:
        lines.append(f"{left_out} arquivo(s) não puderam ser analisados e ficaram fora do resultado.")
    return lines


def build_local_summary(repo_results: List[Dict[str, Any]], reason: str = "endpoint_missing") -> str:
    findings = [
        f for repo in repo_results for f in repo.get("findings", []) if f.get("severity") in SEVERITY_ORDER
    ]
    failed_count = sum(1 for repo in repo_results if repo.get("error"))
    review_count = sum(len(repo.get("review", [])) for repo in repo_results)
    by_severity = {level: sum(1 for f in findings if f.get("severity") == level) for level in SEVERITY_ORDER}
    severity_list = ", ".join(f"{by_severity[level]} {level}" for level in SEVERITY_ORDER if by_severity[level])
    by_type: Dict[str, int] = {}
    for finding in findings:
        by_type[finding.get("type", "")] = by_type.get(finding.get("type", ""), 0) + 1
    top_types = sorted(by_type.items(), key=lambda item: (-item[1], item[0]))[:5]
    lines = [
        f"{len(findings)} achados de alta confiança em {len(repo_results) - failed_count} repositório(s)"
        + (f": {severity_list}" if severity_list else "") + ".",
    ]
    lines.extend(_coverage_lines(repo_results))
    if top_types:
        lines.append("Tipos mais frequentes: " + "; ".join(f"{name} ({count})" for name, count in top_types) + ".")
    if by_severity["CRITICAL"] or by_severity["HIGH"]:
        lines.append("Prioridade: revogar e rotacionar as credenciais expostas e investigar os itens CRITICAL antes de qualquer outra ação.")
    if review_count:
        lines.append(
            ("1 item de confiança intermediária aguarda" if review_count == 1 else f"{review_count} itens de confiança intermediária aguardam")
            + " revisão manual na aba Revisão."
        )
    lines.append(f"Resumo gerado sem IA local ({LOCAL_SUMMARY_REASONS.get(reason, LOCAL_SUMMARY_REASONS['unreachable'])}).")
    return "\n".join(lines)


def _summary_model(requested: Optional[str], local_models: List[str]) -> str:
    if requested:
        candidate = resolve_model(requested, local_models)
    else:
        candidate = next(
            (name for name in local_models if not any(hint in name.lower() for hint in EMBEDDING_MODEL_HINTS)), None
        )
    if candidate is None:
        raise AiSummaryError("model_missing", local_models)
    return candidate


def _executive_summary(
    api_client: ApiClient,
    repo_results: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    repo_urls: List[str],
    ai_model: Optional[str],
    log_callback: LogCallback,
    cancel_check: CancelCheck,
) -> str:
    try:
        local_models = usable_models(run_cancellable(cancel_check, api_client.get_local_models))
        model = _summary_model(ai_model, local_models)
        triage_prompt = build_triage_prompt(findings, ", ".join(repo_urls))
        summary = checked_ai_answer(run_cancellable(cancel_check, api_client.get_ai_summary, model, triage_prompt))
    except AiSummaryError as exc:
        logging.info(f"Resumo executivo sem IA local: {exc.code}")
        return build_local_summary(repo_results, exc.code)
    _log_message(f"Resumo executivo gerado com o modelo {model}.", log_callback)
    summary = _validate_hallucinations(summary, {"repositories": repo_results})
    coverage = _coverage_lines(repo_results)
    if coverage:
        summary += "\n\n> **Cobertura da análise:** " + " ".join(coverage)
    return summary


def run_repo_analysis(
    repo_urls: List[str],
    output_path: Path,
    log_callback: LogCallback = None,
    progress_callback: ProgressCallback = None,
    include_low_confidence: bool = False,
    cancel_check: CancelCheck = None,
    offline: bool = False,
    ai_model: Optional[str] = None,
) -> Dict[str, Any]:
    try:
        api_client = ApiClient()
        total_repos = len(repo_urls)
        processed_count = 0
        all_repo_results: List[Dict[str, Any]] = []
        if progress_callback:
            progress_callback(0, total_repos)

        for repo_url in repo_urls:
            raise_if_cancelled(cancel_check)
            if progress_callback:
                progress_callback(processed_count, total_repos)

            _log_message(f"Iniciando {repo_url}", log_callback)
            cache_manager: Optional[CacheManager] = None

            try:
                cache_manager = CacheManager(repo_url)
                cached_data = cache_manager.get_cached_results()
                analyzer = RepositoryAnalyzer(
                    repo_url, api_client, log_callback, cached_data,
                    include_low_confidence=include_low_confidence, cancel_check=cancel_check, offline=offline,
                )
                repo_results, current_repo_state = analyzer.run_analysis()
            except Exception as exc:
                logging.error(f"Erro {repo_url}: {exc}")
                reason = _failure_reason(exc)
                all_repo_results.append(_failed_repository(repo_url, reason))
                _log_message(f"Repositório {os.path.basename(repo_url)} não analisado: {reason}", log_callback)
            else:
                all_repo_results.append(repo_results)
                _log_message(f"Repositório {os.path.basename(repo_url)} finalizado.", log_callback)
                try:
                    cache_manager.update_cache(current_repo_state)
                except Exception as exc:
                    logging.warning(f"Cache não atualizado para {repo_url}: {exc}")
            finally:
                if cache_manager is not None:
                    cache_manager.close()
                processed_count += 1
                if progress_callback:
                    progress_callback(processed_count, total_repos)

        if progress_callback:
            progress_callback(processed_count, total_repos)

        raise_if_cancelled(cancel_check)
        executive_summary = ""
        all_findings = [finding for repo in all_repo_results for finding in repo.get('findings', [])]

        if all_findings:
            _log_message("Gerando Resumo Executivo...", log_callback)
            executive_summary = _executive_summary(
                api_client, all_repo_results, all_findings, repo_urls, ai_model, log_callback, cancel_check
            )

        raise_if_cancelled(cancel_check)
        results = {'repositories': all_repo_results, 'executive_summary': executive_summary}
        reporter = ReportGenerator(repo_results=all_repo_results, executive_summary=executive_summary)
        _write_report(reporter, output_path, results)
        return results
    except InterruptedException:
        _log_message("Cancelado.", log_callback)
        raise
    except ReportWriteError:
        raise
    except Exception as e:
        logging.error(f"Erro na análise de repositórios: {e}")
        raise AnalysisError("Falha na análise.") from e

def run_file_analysis(
    file_paths: List[str],
    output_path: Path,
    log_callback: LogCallback = None,
    progress_callback: ProgressCallback = None,
    cancel_check: CancelCheck = None,
) -> Dict[str, Any]:
    try:
        api_client = ApiClient()
        total_files = len(file_paths)
        all_file_results: Dict[str, Any] = {}
        if progress_callback:
            progress_callback(0, total_files)

        processed_count = 0
        hash_to_names: Dict[str, List[str]] = {}
        hash_to_submissions: Dict[str, int] = {}
        for f_path in file_paths:
            raise_if_cancelled(cancel_check)
            file_hash = calculate_sha256(f_path)
            if file_hash:
                names = hash_to_names.setdefault(file_hash, [])
                if os.path.basename(f_path) not in names:
                    names.append(os.path.basename(f_path))
                hash_to_submissions[file_hash] = hash_to_submissions.get(file_hash, 0) + 1
            else:
                _log_message(f"Falha hash: {f_path}", log_callback)
                processed_count += 1
                if progress_callback:
                    progress_callback(processed_count, total_files)

        if not hash_to_names:
            raise NoValidTargetsError("Sem hashes validos.")

        hash_to_filename: Dict[str, str] = {f_hash: ", ".join(names) for f_hash, names in hash_to_names.items()}
        with cancellable_executor(max_workers=5) as executor:
            future_to_hash: Dict[Future[Any], str] = {
                executor.submit(api_client.check_file_multi, f_hash): f_hash
                for f_hash in hash_to_filename
            }
            for future in iter_completed(future_to_hash, cancel_check):
                f_hash = future_to_hash[future]
                filename = hash_to_filename[f_hash]
                try:
                    result = future.result()
                    result['filename'] = filename
                    all_file_results[f_hash] = result
                except Exception as exc:
                    logging.error(f"Erro arquivo {filename}: {exc}")
                    all_file_results[f_hash] = {"error": _failure_reason(exc), "filename": filename}
                processed_count += hash_to_submissions[f_hash]
                if progress_callback:
                    progress_callback(processed_count, total_files)

        raise_if_cancelled(cancel_check)
        results = {'files': all_file_results}
        reporter = ReportGenerator(file_results=all_file_results)
        _write_report(reporter, output_path, results)
        return results
        
    except (NoValidTargetsError, InterruptedException, ReportWriteError):
        raise
    except Exception as e:
        logging.error(f"ERRO ARQUIVOS: {e}")
        raise AnalysisError("Falha arquivos.") from e

GUARDRAIL_IP = re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)')
GUARDRAIL_URL = re.compile(r'https?://[^\s<>"\'`)\]}|]+', re.IGNORECASE)
GUARDRAIL_HASH = re.compile(r'\b[a-fA-F0-9]{64}\b')
GUARDRAIL_VERSION_PREFIX = re.compile(r'(?:\bvers(?:ão|ao|ion)|\brelease)\s+$', re.IGNORECASE)
GUARDRAIL_TRAILING = ".,;:!?*_"
GUARDRAIL_REFANG = (
    (re.compile(r'hxxp', re.IGNORECASE), 'http'),
    (re.compile(r'\[://\]'), '://'),
    (re.compile(r'\[\.\]|\(\.\)|\{\.\}'), '.'),
    (re.compile(r'\[:\]'), ':'),
)
GUARDRAIL_LISTED = 10

def _refang(text: str) -> str:
    for pattern, replacement in GUARDRAIL_REFANG:
        text = pattern.sub(replacement, text)
    return text

def _normalise_url(url: str) -> str:
    cleaned = url.rstrip(GUARDRAIL_TRAILING)
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return cleaned.lower()
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path.rstrip('/'), parts.query, ''))

def _ips_in(text: str) -> List[str]:
    found: List[str] = []
    for match in GUARDRAIL_IP.finditer(text):
        if GUARDRAIL_VERSION_PREFIX.search(text[:match.start()]):
            continue
        if all(int(octet) <= 255 for octet in match.group().split('.')):
            found.append(match.group())
    return found

def _urls_in(text: str) -> List[str]:
    return [_normalise_url(match) for match in GUARDRAIL_URL.findall(text)]

def _known_indicator_texts(analysis_data: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    texts: List[str] = []
    repo_urls: List[str] = []
    for group in ('ips', 'urls', 'files'):
        texts.extend(str(key) for key in (analysis_data.get(group) or {}))
    for repo in analysis_data.get('repositories') or []:
        repo_url = _refang(str(repo.get('url') or ''))
        if repo_url:
            texts.append(repo_url)
            repo_urls.extend(_urls_in(repo_url))
        texts.extend(str(ioc.get('ioc') or '') for ioc in repo.get('extracted_iocs') or [])
    return [_refang(text) for text in texts if text], repo_urls

def _unknown(found: List[str], known: Set[str]) -> List[str]:
    return [item for item in dict.fromkeys(found) if item not in known]

def _validate_hallucinations(summary: str, analysis_data: Dict[str, Any]) -> str:
    known_texts, repo_urls = _known_indicator_texts(analysis_data)
    known_ips = {ip for text in known_texts for ip in _ips_in(text)}
    known_urls = {url for text in known_texts for url in _urls_in(text)}
    known_hashes = {digest.lower() for text in known_texts for digest in GUARDRAIL_HASH.findall(text)}

    readable = _refang(summary)
    unknown_ips = _unknown(_ips_in(readable), known_ips)
    unknown_urls = [
        url for url in _unknown(_urls_in(readable), known_urls)
        if not any(url.startswith(f"{repo_url}/") for repo_url in repo_urls)
    ]
    unknown_hashes = _unknown([digest.lower() for digest in GUARDRAIL_HASH.findall(readable)], known_hashes)

    warnings: List[str] = []
    if unknown_ips:
        warnings.append(f"IPs alucinados: {', '.join(unknown_ips[:GUARDRAIL_LISTED])}")
    if unknown_urls:
        warnings.append(f"URLs alucinadas: {', '.join(unknown_urls[:GUARDRAIL_LISTED])}")
    if unknown_hashes:
        warnings.append(f"Hashes alucinados: {', '.join(unknown_hashes[:GUARDRAIL_LISTED])}")

    if warnings:
        details = "; ".join(warnings)
        summary += (
            "\n\n> **ALERTA DE SEGURANÇA (GUARDRAIL):** O modelo citou indicadores que NÃO constam "
            f"nos dados analisados. Desconsidere: {details}"
        )

    return summary

def usable_models(listing: List[str]) -> List[str]:
    if len(listing) == 1 and listing[0] in MODEL_LIST_ERRORS:
        raise AiSummaryError(MODEL_LIST_ERRORS[listing[0]])
    return listing

def resolve_model(model: str, local_models: List[str]) -> Optional[str]:
    if model in local_models:
        return model
    if ":" not in model and f"{model}:latest" in local_models:
        return f"{model}:latest"
    return None

def checked_ai_answer(answer: str) -> str:
    text = (answer or "").strip()
    if not text:
        raise AiSummaryError("empty_answer")
    if text in AI_ANSWER_ERRORS:
        raise AiSummaryError(AI_ANSWER_ERRORS[text])
    if text.startswith(AI_REFUSAL_PREFIX):
        raise AiSummaryError("refused", detail=text[len(AI_REFUSAL_PREFIX):].strip())
    return text

def generate_ai_summary(
    analysis_data: Dict[str, Any],
    model: str,
    log_callback: LogCallback = None,
    status_callback: Optional[Callable[[str, str], None]] = None
) -> str:
    _log_message("Preparando dossie IA...", log_callback)
    if not any(analysis_data.values()):
        raise AiSummaryError("no_analysis")

    prompt = build_dossier_prompt(analysis_data)

    if status_callback:
        status_callback("Em Andamento", f"Enviando para {model}...")

    api_client = ApiClient()
    local_models = usable_models(api_client.get_local_models())
    resolved_model = resolve_model(model, local_models)
    if resolved_model is None:
        raise AiSummaryError("model_missing", local_models)

    summary = checked_ai_answer(api_client.get_ai_summary(resolved_model, prompt))
    return _validate_hallucinations(summary, analysis_data)

def get_ai_summary(
    analysis_data: Dict[str, Any], 
    model: str, 
    log_callback: LogCallback = None,
    status_callback: Optional[Callable[[str, str], None]] = None
) -> str:
    try:
        return generate_ai_summary(analysis_data, model, log_callback, status_callback)
    except AiSummaryError as exc:
        message = f"Erro: {AI_ERROR_TEXT.get(exc.code, exc.code)}"
        if exc.models:
            message += f" Modelos disponíveis: {', '.join(exc.models)}."
        if exc.detail:
            message += f" Motivo: {exc.detail}"
        return message
