"""
LLM API istemcisi — OpenAI, Anthropic, Google, Groq ve OpenAI-uyumlu API'leri destekler.

Yapılandırma:
- Ortam değişkenleri: LLM_API_KEY, LLM_API_BASE (varsayılan), LLM_MODEL
- .env dosyası desteklenir (python-dotenv varsa)
"""

import json
import logging
import os
import time
from typing import Any, Dict, List, Optional
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

logger = logging.getLogger('code-health-bot.ai.client')

# Bilinen sağlayıcı varsayılanları
_PROVIDER_DEFAULTS: Dict[str, Dict[str, str]] = {
    'openai': {
        'base_url': 'https://api.openai.com/v1/chat/completions',
        'env_key': 'OPENAI_API_KEY',
        'default_model': 'gpt-4o-mini',
    },
    'anthropic': {
        'base_url': 'https://api.anthropic.com/v1/messages',
        'env_key': 'ANTHROPIC_API_KEY',
        'default_model': 'claude-3-5-haiku-latest',
    },
    'google': {
        'base_url': 'https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent',
        'env_key': 'GOOGLE_API_KEY',
        'default_model': 'gemini-2.0-flash',
    },
    'groq': {
        'base_url': 'https://api.groq.com/openai/v1/chat/completions',
        'env_key': 'GROQ_API_KEY',
        'default_model': 'llama-3.1-8b-instant',
    },
    'deepseek': {
        'base_url': 'https://api.deepseek.com/v1/chat/completions',
        'env_key': 'DEEPSEEK_API_KEY',
        'default_model': 'deepseek-chat',
    },
    'openrouter': {
        'base_url': 'https://openrouter.ai/api/v1/chat/completions',
        'env_key': 'OPENROUTER_API_KEY',
        'default_model': 'openai/gpt-4o-mini',
    },
    'ollama': {
        'base_url': 'http://localhost:11434/v1/chat/completions',
        'env_key': 'OLLAMA_API_KEY',
        'default_model': 'llama3.1',
    },
    'custom': {
        'base_url': '',
        'env_key': 'LLM_API_KEY',
        'default_model': '',
    },
}


class LLMError(Exception):
    """LLM API hataları için özel exception."""


class LLMClient:
    """LLM API istemcisi — çoklu sağlayıcı desteği."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        provider: str = 'custom',
        max_tokens: int = 4096,
        temperature: float = 0.1,
        timeout: int = 30,
        max_retries: int = 1,
    ):
        """
        LLM istemcisini yapılandır.

        Args:
            api_key: API anahtarı. None ise ortam değişkeninden okunur.
            base_url: API endpoint URL'si. None ise provider varsayılanı.
            model: Model adı. None ise provider varsayılanı.
            provider: Sağlayıcı adı ('openai', 'anthropic', 'google', 'groq', 'ollama', 'custom').
            max_tokens: Maksimum çıktı token sayısı.
            temperature: Model sıcaklığı (0-2). Analiz için düşük tutulmalı.
            timeout: HTTP istek zaman aşımı (saniye).
            max_retries: Başarısız isteklerde tekrar sayısı.
        """
        self.provider = provider.lower()
        defaults = _PROVIDER_DEFAULTS.get(self.provider, _PROVIDER_DEFAULTS['custom'])

        # API anahtarı çözümle
        if api_key:
            self.api_key = api_key
        else:
            self.api_key = os.environ.get(defaults['env_key'], '')
        if not self.api_key:
            # Generic LLM_API_KEY fallback
            self.api_key = os.environ.get('LLM_API_KEY', '')

        # API anahtarı hala yoksa ve ollama değilse hata
        if not self.api_key and self.provider != 'ollama':
            raise LLMError(
                f"API anahtarı bulunamadı. {defaults['env_key']} veya "
                f"LLM_API_KEY ortam değişkenini ayarlayın."
            )

        # URL
        if base_url:
            self.base_url = base_url
        else:
            self.base_url = defaults['base_url']
        if not self.base_url and self.provider == 'custom':
            self.base_url = os.environ.get(
                'LLM_API_BASE', 'https://api.openai.com/v1/chat/completions'
            )

        # Model
        if model:
            self.model = model
        else:
            self.model = os.environ.get('LLM_MODEL', defaults['default_model'])
        if not self.model:
            raise LLMError(
                "Model belirtilmedi. LLM_MODEL ortam değişkenini ayarlayın "
                "veya model parametresini verin."
            )

        self.max_tokens = max_tokens
        self.temperature = temperature
        self.timeout = timeout
        self.max_retries = max_retries

    def chat(
        self,
        messages: List[Dict[str, str]],
        system: Optional[str] = None,
    ) -> str:
        """
        LLM'e mesaj gönder ve yanıtı döndür.

        Args:
            messages: Sohbet mesajları listesi [{'role': 'user', 'content': '...'}].
            system: Sistem prompt'u (messages başına eklenir).

        Returns:
            LLM'in metin yanıtı.

        Raises:
            LLMError: API hatası veya zaman aşımı durumunda.
        """
        full_messages: List[Dict[str, str]] = []
        if system:
            full_messages.append({'role': 'system', 'content': system})
        full_messages.extend(messages)

        if self.provider == 'anthropic':
            return self._call_anthropic(full_messages)
        if self.provider == 'google':
            return self._call_google(full_messages)
        # OpenAI-uyumlu (OpenAI, Groq, DeepSeek, OpenRouter, Ollama, custom)
        return self._call_openai_compatible(full_messages)

    def analyze_code(
        self,
        system_prompt: str,
        user_prompt: str,
    ) -> Dict[str, Any]:
        """
        Tek seferde kod analizi yap ve JSON sonucu parse et.

        Args:
            system_prompt: Analizör sistem prompt'u.
            user_prompt: Dosya içeriğini içeren kullanıcı prompt'u.

        Returns:
            Parse edilmiş JSON sonuç (issues, metrics, score_hint).
        """
        raw = self.chat(
            messages=[{'role': 'user', 'content': user_prompt}],
            system=system_prompt,
        )
        return _parse_json_response(raw)

    # ── Provider-specific implementations ─────────────────────

    def _call_openai_compatible(self, messages: List[Dict[str, str]]) -> str:
        """OpenAI-uyumlu Chat Completions API çağrısı."""
        payload = json.dumps({
            'model': self.model,
            'messages': messages,
            'max_tokens': self.max_tokens,
            'temperature': self.temperature,
        }).encode('utf-8')

        headers = {
            'Content-Type': 'application/json',
            'Authorization': f'Bearer {self.api_key}',
        }

        # OpenRouter özel header'ları
        if self.provider == 'openrouter':
            headers['HTTP-Referer'] = 'https://github.com/code-health-bot'
            headers['X-Title'] = 'Code Health Bot'

        return self._http_post(self.base_url, payload, headers)

    def _call_anthropic(self, messages: List[Dict[str, str]]) -> str:
        """Anthropic Messages API çağrısı."""
        # Anthropic sistem mesajını ayrı alır
        system_content = ''
        user_messages: List[Dict[str, Any]] = []
        for msg in messages:
            if msg['role'] == 'system':
                system_content = msg['content']
            else:
                user_messages.append({
                    'role': msg['role'],
                    'content': msg['content'],
                })

        payload = json.dumps({
            'model': self.model,
            'max_tokens': self.max_tokens,
            'system': system_content,
            'messages': user_messages,
        }).encode('utf-8')

        headers = {
            'Content-Type': 'application/json',
            'x-api-key': self.api_key,
            'anthropic-version': '2023-06-01',
        }

        return self._http_post(self.base_url, payload, headers)

    def _call_google(self, messages: List[Dict[str, str]]) -> str:
        """Google Gemini API çağrısı."""
        url = self.base_url.replace('{model}', self.model)
        if '?' in url:
            url += '&key=' + self.api_key
        else:
            url += '?key=' + self.api_key

        # Google formatına dönüştür
        contents: List[Dict[str, Any]] = []
        system_instruction = ''
        for msg in messages:
            if msg['role'] == 'system':
                system_instruction = msg['content']
            else:
                role = 'user' if msg['role'] == 'user' else 'model'
                contents.append({
                    'role': role,
                    'parts': [{'text': msg['content']}],
                })

        body: Dict[str, Any] = {
            'contents': contents,
            'generationConfig': {
                'maxOutputTokens': self.max_tokens,
                'temperature': self.temperature,
            },
        }
        if system_instruction:
            body['systemInstruction'] = {
                'parts': [{'text': system_instruction}],
            }

        payload = json.dumps(body).encode('utf-8')
        headers = {'Content-Type': 'application/json'}

        return self._http_post(url, payload, headers)

    def _http_post(self, url: str, payload: bytes, headers: Dict[str, str]) -> str:
        """HTTP POST isteği, retry mantığı ile."""
        last_error: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            try:
                req = Request(url, data=payload, headers=headers)
                with urlopen(req, timeout=self.timeout) as resp:
                    data = json.loads(resp.read().decode('utf-8'))
                return self._extract_content(data)
            except HTTPError as e:
                last_error = e
                body = ''
                try:
                    body = e.read().decode('utf-8')[:500]
                except Exception:
                    pass
                logger.warning('HTTP %s (deneme %d/%d): %s', e.code, attempt + 1,
                               self.max_retries + 1, body)
                if e.code == 429 and attempt < self.max_retries:
                    time.sleep(2 ** attempt)
                    continue
                raise LLMError(
                    f'LLM API hatası ({e.code}): {body or str(e)}'
                ) from e
            except (URLError, OSError) as e:
                last_error = e
                logger.warning('Bağlantı hatası (deneme %d/%d): %s',
                               attempt + 1, self.max_retries + 1, e)
                if attempt < self.max_retries:
                    time.sleep(2 ** attempt)
                    continue
                raise LLMError(f'LLM API bağlantı hatası: {e}') from e
        raise LLMError(f'Maksimum deneme sayısı aşıldı: {last_error}')

    def _extract_content(self, data: Dict[str, Any]) -> str:
        """Sağlayıcıya göre yanıttan metin içeriğini çıkar."""
        if self.provider == 'anthropic':
            # Anthropic formatı: {'content': [{'type': 'text', 'text': '...'}]}
            for block in data.get('content', []):
                if block.get('type') == 'text':
                    return block['text']
            raise LLMError('Anthropic yanıtında text bloğu bulunamadı')

        if self.provider == 'google':
            # Google formatı: {'candidates': [{'content': {'parts': [{'text': '...'}]}}]}
            candidates = data.get('candidates', [])
            if not candidates:
                raise LLMError('Google yanıtında candidate bulunamadı')
            parts = candidates[0].get('content', {}).get('parts', [])
            return ''.join(p.get('text', '') for p in parts)

        # OpenAI-uyumlu: {'choices': [{'message': {'content': '...'}}]}
        choices = data.get('choices', [])
        if not choices:
            raise LLMError(f'LLM yanıtında choices bulunamadı: {data}')
        return choices[0].get('message', {}).get('content', '')


def _parse_json_response(raw: str) -> Dict[str, Any]:
    """LLM yanıtından JSON parse et, markdown bloklarını temizle."""
    text = raw.strip()

    # ```json ... ``` bloklarını çıkar
    if text.startswith('```'):
        lines = text.split('\n')
        # İlk satırı atla (``` veya ```json)
        if len(lines) > 1:
            lines = lines[1:]
        # Son satır ``` ise onu da atla
        if lines and lines[-1].strip() == '```':
            lines = lines[:-1]
        text = '\n'.join(lines)

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Bazen LLM JSON'dan önce/sonra metin ekler — {...} bloğunu bul
        start = text.find('{')
        end = text.rfind('}')
        if start != -1 and end != -1 and end > start:
            try:
                return json.loads(text[start:end + 1])
            except json.JSONDecodeError:
                pass
        logger.warning('LLM yanıtı JSON parse edilemedi: %s...', text[:200])
        return {'issues': [], 'metrics': {}, 'score_hint': 100,
                '_parse_error': True, '_raw': text[:1000]}


def create_client(
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
    model: Optional[str] = None,
    provider: Optional[str] = None,
) -> LLMClient:
    """
    Kolay LLMClient oluşturma.

    Ortam değişkenlerinden otomatik algılama:
    - LLM_PROVIDER: Sağlayıcı adı (openai, anthropic, google, groq, vb.)
    - LLM_API_KEY: API anahtarı
    - LLM_API_BASE: Özel API endpoint'i
    - LLM_MODEL: Model adı

    Args:
        api_key: API anahtarı (ortam değişkenini override eder).
        base_url: API URL'si (ortam değişkenini override eder).
        model: Model adı (ortam değişkenini override eder).
        provider: Sağlayıcı (ortam değişkenini override eder).

    Returns:
        Yapılandırılmış LLMClient.
    """
    prov = (provider or os.environ.get('LLM_PROVIDER', 'custom')).lower()
    return LLMClient(
        api_key=api_key,
        base_url=base_url,
        model=model,
        provider=prov,
    )
