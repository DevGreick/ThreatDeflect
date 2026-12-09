import hashlib
import html
import logging
import re
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from xml.etree.ElementTree import Element

import markdown
from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape
from markdown.extensions import Extension
from markdown.treeprocessors import Treeprocessor
from markupsafe import Markup
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import get_lexer_by_name

ROOT = Path(__file__).resolve().parent
DOCS_DIR = ROOT.parent / "docs"
TEMPLATES_DIR = ROOT / "templates"
STATIC_DIR = ROOT / "static"
DIST_DIR = ROOT / "dist"
MD_LINK = re.compile(r"^(?:\./)?([A-Za-z0-9_-]+)\.md(#[A-Za-z0-9_-]*)?$")
CODE_BLOCK = re.compile(r'<div class="language-([A-Za-z0-9_+-]+) highlight">')
LINK_TARGET = re.compile(r'(?:href|src)="([^"?#]*)(?:\?[^"#]*)?(?:#([^"]*))?"')
ELEMENT_ID = re.compile(r'\bid="([^"]+)"')
INLINE_CODE = re.compile(r"`([^`]+)`")
TABLE_OPEN = re.compile(r"<table(\s[^>]*)?>")
HEADING_ANCHOR = re.compile(r'<a class="anchor"[^>]*>.*?</a>')
PAGEFIND_TIMEOUT_SECONDS = 600

logger = logging.getLogger("threatdeflect.site")


@dataclass(frozen=True)
class NavItem:
    slug: str
    title: str
    description: str
    group: str
    number: int
    url: str


class LinkRewriter(Treeprocessor):
    def __init__(self, md: markdown.Markdown, docs_url: str) -> None:
        super().__init__(md)
        self.docs_url = docs_url

    def run(self, root: Element) -> None:
        for anchor in root.iter("a"):
            href = anchor.get("href", "")
            match = MD_LINK.match(href)
            if match:
                slug = match.group(1)
                target = self.docs_url if slug == "index" else f"{self.docs_url}{slug}/"
                anchor.set("href", target + (match.group(2) or ""))
            elif href.startswith(("http://", "https://")):
                anchor.set("rel", "noopener")


class LinkRewriterExtension(Extension):
    def __init__(self, docs_url: str) -> None:
        super().__init__()
        self.docs_url = docs_url

    def extendMarkdown(self, md: markdown.Markdown) -> None:
        md.treeprocessors.register(LinkRewriter(md, self.docs_url), "threatdeflect_links", 1)


def build_markdown(docs_url: str, anchor_title: str) -> markdown.Markdown:
    return markdown.Markdown(
        extensions=[
            "toc",
            "tables",
            "attr_list",
            "md_in_html",
            "admonition",
            "def_list",
            "footnotes",
            "pymdownx.details",
            "pymdownx.superfences",
            "pymdownx.highlight",
            "pymdownx.inlinehilite",
            "pymdownx.tabbed",
            "pymdownx.critic",
            "pymdownx.keys",
            "pymdownx.mark",
            "pymdownx.tasklist",
            LinkRewriterExtension(docs_url),
        ],
        extension_configs={
            "toc": {"permalink": "#", "permalink_class": "anchor", "permalink_title": anchor_title},
            "pymdownx.highlight": {"pygments_lang_class": True},
            "pymdownx.tabbed": {"alternate_style": True},
            "pymdownx.tasklist": {"custom_checkbox": True},
        },
        output_format="html",
    )


def inline_code(text: str) -> Markup:
    return Markup(INLINE_CODE.sub(r"<code>\1</code>", html.escape(text, quote=False)))


def wrap_tables(body: str) -> str:
    return TABLE_OPEN.sub(lambda match: f'<div class="table-wrap">{match.group(0)}', body).replace("</table>", "</table></div>")


def split_title(body: str, fallback: str) -> Tuple[Markup, Markup]:
    marker = body.find("</h1>")
    if marker == -1:
        return Markup(f"<h1>{html.escape(fallback)}</h1>"), Markup(body)
    end = marker + len("</h1>")
    return Markup(HEADING_ANCHOR.sub("", body[:end])), Markup(body[end:])


def label_code_blocks(body: str) -> str:
    return CODE_BLOCK.sub(r'<div class="language-\1 highlight" data-lang="\1">', body)


def hide_anchors_from_search(body: str) -> str:
    return body.replace('<a class="anchor" ', '<a class="anchor" data-pagefind-ignore ')


def render_snippet(code: str, language: str) -> Markup:
    rendered = highlight(code, get_lexer_by_name(language), HtmlFormatter(cssclass="highlight", wrapcode=True))
    return Markup(rendered.replace('<div class="highlight">', f'<div class="language-{language} highlight" data-lang="{language}">', 1))


def flatten_toc(tokens: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    flat: List[Dict[str, Any]] = []
    for token in tokens:
        if token["level"] in (2, 3):
            flat.append({"id": token["id"], "name": html.unescape(token["name"]), "level": token["level"]})
        flat.extend(flatten_toc(token.get("children", [])))
    return flat


def first_heading(tokens: Iterable[Dict[str, Any]]) -> Optional[str]:
    for token in tokens:
        if token["level"] == 1:
            return html.unescape(token["name"])
    return None


def copy_static(out_root: Path, base: str) -> Dict[str, str]:
    target = out_root / "assets"
    target.mkdir(parents=True, exist_ok=True)
    versions: Dict[str, str] = {}
    for source in sorted(STATIC_DIR.iterdir()):
        if source.is_file():
            shutil.copy2(source, target / source.name)
            digest = hashlib.sha256(source.read_bytes()).hexdigest()[:10]
            versions[source.name] = f"{base}assets/{source.name}?v={digest}"
    return versions


def make_environment(assets: Dict[str, str], config: Dict[str, Any]) -> Environment:
    environment = Environment(
        loader=FileSystemLoader(TEMPLATES_DIR),
        autoescape=select_autoescape(["html", "xml"]),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    environment.globals["asset"] = assets.__getitem__
    environment.globals["pages"] = config["pages"]
    environment.filters["code"] = inline_code
    return environment


def write_page(out_root: Path, base: str, url: str, content: str) -> None:
    target = out_root.joinpath(url[len(base):], "index.html")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def build_nav(config: Dict[str, Any], lang: str, docs_url: str) -> Tuple[List[Dict[str, Any]], List[NavItem]]:
    groups: List[Dict[str, Any]] = []
    items: List[NavItem] = []
    for group in config["groups"]:
        entries: List[NavItem] = []
        for slug in group["pages"]:
            meta = config["pages"][slug]
            url = docs_url if slug == "index" else f"{docs_url}{slug}/"
            item = NavItem(slug, meta[lang], meta[f"{lang}_desc"], group[lang], len(items) + 1, url)
            entries.append(item)
            items.append(item)
        groups.append({"title": group[lang], "items": entries})
    return groups, items


def language_links(config: Dict[str, Any], path_for: Dict[str, str]) -> List[Dict[str, str]]:
    return [
        {"lang": lang, "code": meta["code"], "short": meta["short"], "name": meta["name"], "url": path_for[lang]}
        for lang, meta in config["langs"].items()
    ]


def build_docs(config: Dict[str, Any], environment: Environment, out_root: Path) -> List[str]:
    site = config["site"]
    base = site["base"]
    template = environment.get_template("doc.html")
    urls: List[str] = []
    navs = {lang: build_nav(config, lang, f"{base}docs/{meta['prefix']}") for lang, meta in config["langs"].items()}
    for lang, meta in config["langs"].items():
        ui = config["ui"][lang]
        docs_url = f"{base}docs/{meta['prefix']}"
        groups, items = navs[lang]
        for index, item in enumerate(items):
            source = DOCS_DIR / f"{item.slug}.{lang}.md"
            md = build_markdown(docs_url, ui["anchor"])
            body = wrap_tables(hide_anchors_from_search(label_code_blocks(md.convert(source.read_text(encoding="utf-8")))))
            title = first_heading(md.toc_tokens) or item.title
            title_html, content_html = split_title(body, item.title)
            languages = language_links(config, {other: navs[other][1][index].url for other in config["langs"]})
            page_title = f"ThreatDeflect · {ui['docs']}" if item.slug == "index" else f"{title} · ThreatDeflect"
            rendered = template.render(
                kind="doc",
                lang=lang,
                L=meta,
                ui=ui,
                site=site,
                url=item.url,
                home_url=f"{base}{meta['prefix']}",
                docs_url=docs_url,
                languages=languages,
                page_title=page_title,
                description=item.description,
                page=item,
                title_html=title_html,
                content_html=content_html,
                toc=flatten_toc(md.toc_tokens),
                groups=groups,
                prev=items[index - 1] if index > 0 else None,
                next=items[index + 1] if index + 1 < len(items) else None,
            )
            write_page(out_root, base, item.url, rendered)
            urls.append(item.url)
    return urls


def build_landing(config: Dict[str, Any], environment: Environment, out_root: Path) -> List[str]:
    site = config["site"]
    base = site["base"]
    template = environment.get_template("landing.html")
    homes = {lang: f"{base}{meta['prefix']}" for lang, meta in config["langs"].items()}
    ci_snippet = render_snippet(config["snippets"]["ci"], "yaml")
    urls: List[str] = []
    for lang, meta in config["langs"].items():
        copy = config["landing"][lang]
        rendered = template.render(
            kind="landing",
            lang=lang,
            L=meta,
            ui=config["ui"][lang],
            site=site,
            url=homes[lang],
            home_url=homes[lang],
            docs_url=f"{base}docs/{meta['prefix']}",
            languages=language_links(config, homes),
            page_title=copy["title"],
            description=copy["description"],
            t=copy,
            ci_snippet=ci_snippet,
        )
        write_page(out_root, base, homes[lang], rendered)
        urls.append(homes[lang])
    return urls


def build_not_found(config: Dict[str, Any], environment: Environment, out_root: Path) -> None:
    site = config["site"]
    base = site["base"]
    meta = config["langs"]["pt"]
    rendered = environment.get_template("404.html").render(
        kind="error",
        lang="pt",
        L=meta,
        ui=config["ui"]["pt"],
        ui_en=config["ui"]["en"],
        site=site,
        url=f"{base}404.html",
        home_url=base,
        docs_url=f"{base}docs/",
        languages=language_links(config, {lang: f"{base}{item['prefix']}" for lang, item in config["langs"].items()}),
        page_title=f"{config['ui']['pt']['not_found_title']} · ThreatDeflect",
        description=config["ui"]["pt"]["not_found_text"],
    )
    (out_root / "404.html").write_text(rendered, encoding="utf-8")


def write_sitemap(out_root: Path, origin: str, urls: List[str]) -> None:
    rows = "".join(f"<url><loc>{html.escape(origin + url)}</loc></url>" for url in sorted(urls))
    document = f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{rows}</urlset>\n'
    (out_root / "sitemap.xml").write_text(document, encoding="utf-8")


def resolve_target(out_root: Path, base: str, target: str) -> Path:
    relative = target[len(base):]
    path = out_root / relative
    if relative == "" or relative.endswith("/"):
        return path / "index.html"
    return path


def check_links(out_root: Path, base: str) -> List[str]:
    ids: Dict[Path, set] = {}
    problems: List[str] = []
    pages = sorted(out_root.rglob("*.html"))
    for page in pages:
        ids[page] = set(ELEMENT_ID.findall(page.read_text(encoding="utf-8")))
    for page in pages:
        for target, fragment in LINK_TARGET.findall(page.read_text(encoding="utf-8")):
            if not target.startswith(base):
                continue
            path = resolve_target(out_root, base, target)
            source = page.relative_to(out_root)
            if not path.exists():
                problems.append(f"{source}: {target} não existe")
            elif fragment and path in ids and fragment not in ids[path]:
                problems.append(f"{source}: âncora #{fragment} não existe em {target}")
    return problems


def run_pagefind(out_root: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-m", "pagefind", "--site", str(out_root)],
        capture_output=True,
        text=True,
        timeout=PAGEFIND_TIMEOUT_SECONDS,
        check=False,
    )
    if result.returncode != 0:
        logger.error("Pagefind falhou:\n%s%s", result.stdout[-4000:], result.stderr[-4000:])
        raise SystemExit(1)
    for line in result.stdout.splitlines():
        if line.strip().startswith(("Indexed", "Finished")):
            logger.info("pagefind: %s", line.strip())


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    config = tomllib.loads((ROOT / "site.toml").read_text(encoding="utf-8"))
    site = config["site"]
    base = site["base"]
    out_root = DIST_DIR / base.strip("/")
    if DIST_DIR.exists():
        shutil.rmtree(DIST_DIR)
    out_root.mkdir(parents=True)
    environment = make_environment(copy_static(out_root, base), config)
    urls = build_docs(config, environment, out_root) + build_landing(config, environment, out_root)
    build_not_found(config, environment, out_root)
    write_sitemap(out_root, site["origin"], urls)
    problems = check_links(out_root, base)
    for problem in problems:
        logger.error("link quebrado: %s", problem)
    if problems:
        return 1
    run_pagefind(out_root)
    logger.info("Site gerado em %s com %d páginas.", out_root, len(urls))
    return 0


if __name__ == "__main__":
    sys.exit(main())
