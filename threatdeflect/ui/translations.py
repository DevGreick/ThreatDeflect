# threatdeflect/ui/translations.py

import json
import os
import configparser
import logging
import locale 
from typing import Dict, Any, Optional, Tuple

from threatdeflect.utils.utils import get_config_path, resource_path


FALLBACK_TRANSLATIONS = {
    "pt_br": {
        "window_title": "ThreatDeflect",
        "settings_title": "Configurações",
        "general_tab": "Geral",
        "api_keys_tab": "Chaves de API",
        "about_tab": "Sobre"
    },
    "en_us": {
        "window_title": "ThreatDeflect",
        "settings_title": "Settings",
        "general_tab": "General",
        "api_keys_tab": "API Keys",
        "about_tab": "About"
    }
}

LOGGER = logging.getLogger(__name__)
PORTUGUESE_LOCALE_PREFIXES = ("pt", "portuguese")
SUPPORTED_LANGUAGES: Tuple[str, ...] = ("pt_br", "en_us")
DEFAULT_LANGUAGE = "en_us"


def normalise_language(value: str) -> Optional[str]:
    candidate = value.strip().lower().replace("-", "_")
    return candidate if candidate in SUPPORTED_LANGUAGES else None


def detect_system_language() -> str:
    try:
        system_lang_code, _ = locale.getlocale()
    except (ValueError, TypeError) as exc:
        LOGGER.warning("Não foi possível detectar o idioma do sistema (%s). Usando '%s'.", type(exc).__name__, DEFAULT_LANGUAGE)
        return DEFAULT_LANGUAGE
    if system_lang_code and system_lang_code.lower().startswith(PORTUGUESE_LOCALE_PREFIXES):
        return 'pt_br'
    return DEFAULT_LANGUAGE


class Translator:
    def __init__(self, persist_detected: bool = True) -> None:
        self.persist_detected = persist_detected
        self.language = self._load_language_preference()
        self.translations = self._load_translations()

    def _load_language_preference(self) -> str:
        config = configparser.ConfigParser()
        config_path = get_config_path()
        try:
            config.read(config_path)
            has_language = config.has_option('General', 'language')
            configured = normalise_language(config.get('General', 'language', fallback='')) if has_language else None
        except (configparser.Error, UnicodeDecodeError) as exc:
            LOGGER.warning("Arquivo de configuração inválido (%s). Usando o idioma do sistema.", type(exc).__name__)
            return self._detect_system_language()

        if configured:
            return configured
        if has_language:
            LOGGER.warning("Idioma configurado não é suportado. Usando o idioma do sistema.")
            return self._detect_system_language()

        detected_lang = self._detect_system_language()
        LOGGER.debug("Nenhuma configuração de idioma encontrada. Idioma do sistema: %s", detected_lang)
        if not self.persist_detected:
            return detected_lang
        try:
            if not config.has_section('General'):
                config.add_section('General')
            config.set('General', 'language', detected_lang)
            with open(config_path, 'w') as configfile:
                config.write(configfile)
        except OSError as exc:
            LOGGER.warning("Não foi possível salvar o idioma detectado (%s).", type(exc).__name__)
        return detected_lang

    @staticmethod
    def _detect_system_language() -> str:
        return detect_system_language()

    @staticmethod
    def _read_language_file(language: str) -> Optional[Dict[str, str]]:
        try:
            with open(resource_path(os.path.join('lang', f'{language}.json')), 'r', encoding='utf-8') as f:
                loaded = json.load(f)
        except (OSError, json.JSONDecodeError):
            return None
        return loaded if isinstance(loaded, dict) else None

    def _load_translations(self) -> Dict[str, str]:
        builtin = FALLBACK_TRANSLATIONS.get(self.language, FALLBACK_TRANSLATIONS[DEFAULT_LANGUAGE])
        for language in dict.fromkeys((self.language, DEFAULT_LANGUAGE)):
            loaded = self._read_language_file(language)
            if loaded is not None:
                return {**builtin, **loaded}
            LOGGER.error("Arquivo de tradução para '%s' não encontrado ou inválido.", language)
        return dict(builtin)

    def get(self, key: str) -> str:
        """Retorna o texto traduzido para uma chave específica."""
        val = self.translations.get(key)
        if val:
            return val
            
        fallback_dict = FALLBACK_TRANSLATIONS.get(self.language, FALLBACK_TRANSLATIONS['en_us'])
        return fallback_dict.get(key, f"_{key}_")

translator = Translator(persist_detected=False)

def T(key: str, **kwargs: Any) -> str:
    """
    Função de atalho para tradução.
    Retorna o texto traduzido e o formata com quaisquer argumentos fornecidos.
    """
    translated_text = translator.get(key)
    if kwargs:
        try:
            return translated_text.format(**kwargs)
        except KeyError as e:
            LOGGER.warning(f"Erro de formatação na chave '{key}'. Placeholder ausente: {e}. Texto: '{translated_text}'")
            return translated_text
    return translated_text
