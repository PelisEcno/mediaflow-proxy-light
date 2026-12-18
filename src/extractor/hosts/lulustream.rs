use async_trait::async_trait;
use regex::Regex;
use rquest::header::{HeaderMap, HeaderName, HeaderValue};
use std::collections::HashMap;
use std::sync::OnceLock;

use crate::extractor::base::{
    build_chrome_client, BaseExtractor, ExtraParams, Extractor, ExtractorError, ExtractorResult,
};

fn sources_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"sources:\s*\[\{file:\s*["'](?P<url>[^"']+)"#).unwrap())
}

pub struct LuluStreamExtractor {
    pub base: BaseExtractor,
    chrome_client: rquest::Client,
}

impl LuluStreamExtractor {
    pub fn new(request_headers: HashMap<String, String>, proxy_url: Option<String>) -> Self {
        let chrome_client = build_chrome_client(proxy_url.as_deref());
        Self {
            base: BaseExtractor::new(request_headers, proxy_url),
            chrome_client,
        }
    }
}

#[async_trait]
impl Extractor for LuluStreamExtractor {
    fn host_name(&self) -> &'static str {
        "LuluStream"
    }

    async fn extract(
        &self,
        url: &str,
        _extra: &ExtraParams,
    ) -> Result<ExtractorResult, ExtractorError> {
        // El CDN de Lulu (tnmr.org) responde 403 a UAs viejos como el Chrome/120 de base.
        let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                  (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
            .to_string();
        // El token del CDN va firmado con el User-Agent *y* el Accept-Language de la página:
        // si el manifiesto se pide con otro idioma (o sin él) responde 403.
        let lang = "en-US,en;q=0.9";

        let mut hm = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&ua) {
            hm.insert(HeaderName::from_static("user-agent"), v);
        }
        hm.insert(
            HeaderName::from_static("accept-language"),
            HeaderValue::from_static(lang),
        );

        let resp = self
            .chrome_client
            .get(url)
            .headers(hm)
            .send()
            .await
            .map_err(|e| ExtractorError::Network(e.to_string()))?;

        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(ExtractorError::Http {
                status,
                message: format!("HTTP {status} from {url}"),
            });
        }

        let html = resp
            .text()
            .await
            .map_err(|e| ExtractorError::Network(e.to_string()))?;

        // Ahora `sources` va dentro de un `eval(function(p,a,c,k,e,d)...)`.
        let find = |text: &str| {
            sources_re()
                .captures(text)
                .and_then(|c| c.name("url"))
                .map(|m| m.as_str().to_string())
        };
        let final_url = find(&html)
            .or_else(|| crate::extractor::packed::unpack_packed_js(&html).and_then(|js| find(&js)))
            .ok_or_else(|| ExtractorError::extract("LuluStream: source URL not found"))?;

        let mut headers = self.base.base_headers.clone();
        headers.insert("referer".to_string(), url.to_string());
        headers.insert("user-agent".to_string(), ua.clone());
        headers.insert("accept-language".to_string(), lang.to_string());

        Ok(ExtractorResult {
            destination_url: final_url,
            request_headers: headers,
            mediaflow_endpoint: "hls_manifest_proxy",
        })
    }
}
