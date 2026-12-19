use async_trait::async_trait;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

use crate::extractor::base::{
    BaseExtractor, ExtraParams, Extractor, ExtractorError, ExtractorResult,
};
use crate::extractor::packed::unpack_packed_js;

fn iframe_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"<iframe[^>]+src=["']([^"']+)["']"#).unwrap())
}
fn m3u8_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(https?://[^"'\s]+\.m3u8[^"'\s]*)"#).unwrap())
}

/// `var links={"hls4":"/stream/…","hls2":"https://…","hls3":"https://…"}` del JS desempacado.
fn links_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#""hls\d*"\s*:\s*"([^"]+)""#).unwrap())
}

/// Todas las fuentes candidatas, en el orden del reproductor: primero las del objeto `links`
/// (relativas resueltas contra la página) y después cualquier `.m3u8` suelto.
fn candidates(js: &str, page_url: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for cap in links_re().captures_iter(js).chain(m3u8_re().captures_iter(js)) {
        let u = resolve_url(page_url, &cap[1].replace("\\/", "/"));
        if !out.contains(&u) {
            out.push(u);
        }
    }
    out
}

pub struct StreamWishExtractor(pub BaseExtractor);

impl StreamWishExtractor {
    pub fn new(request_headers: HashMap<String, String>, proxy_url: Option<String>) -> Self {
        Self(BaseExtractor::new(request_headers, proxy_url))
    }
}

#[async_trait]
impl Extractor for StreamWishExtractor {
    fn host_name(&self) -> &'static str {
        "StreamWish"
    }

    async fn extract(
        &self,
        url: &str,
        _extra: &ExtraParams,
    ) -> Result<ExtractorResult, ExtractorError> {
        let origin = url.split('/').take(3).collect::<Vec<_>>().join("/");
        let referer = self
            .0
            .base_headers
            .get("referer")
            .cloned()
            .unwrap_or_else(|| format!("{origin}/"));

        let mut h = HashMap::new();
        h.insert("referer".to_string(), referer.clone());

        let (html, final_url) = self.0.get_text(url, Some(h.clone())).await?;

        // Check for iframe redirect.
        let (html, iframe_url) = if let Some(cap) = iframe_re().captures(&html) {
            let iframe_src = resolve_url(&final_url, &cap[1]);
            let (inner, u) = self.0.get_text(&iframe_src, Some(h.clone())).await?;
            (inner, u)
        } else {
            (html, final_url)
        };

        // El JS trae varias fuentes (hls2/hls3 en CDNs que a veces están caídos, hls4 en el
        // mismo host): se prueba cada una y se usa la primera que entrega un manifiesto.
        let js = if html.contains("eval(function(p,a,c,k,e,d)") {
            unpack_packed_js(&html)
                .ok_or_else(|| ExtractorError::extract("StreamWish: unpack failed"))?
        } else {
            html
        };
        let list = candidates(&js, &iframe_url);
        if list.is_empty() {
            return Err(ExtractorError::extract("StreamWish: m3u8 not found"));
        }
        let mut final_url_str = None;
        for c in &list {
            match self.0.get_text(c, Some(h.clone())).await {
                Ok((body, _)) if body.trim_start().starts_with("#EXTM3U") => {
                    final_url_str = Some(c.clone());
                    break;
                }
                _ => tracing::debug!("StreamWish: fuente caída {c}"),
            }
        }
        // Si ninguna responde se devuelve la primera: el error real lo dará el manifiesto.
        let final_url_str = final_url_str.unwrap_or_else(|| list[0].clone());

        let parsed_referer = url.split('/').take(3).collect::<Vec<_>>().join("/");
        let mut headers = self.0.base_headers.clone();
        headers.insert("referer".to_string(), referer);
        headers.insert("origin".to_string(), parsed_referer);

        Ok(ExtractorResult {
            destination_url: final_url_str,
            request_headers: headers,
            mediaflow_endpoint: "hls_manifest_proxy",
        })
    }
}

fn resolve_url(base: &str, relative: &str) -> String {
    if relative.starts_with("http") {
        return relative.to_string();
    }
    let origin = base.split('/').take(3).collect::<Vec<_>>().join("/");
    if relative.starts_with('/') {
        format!("{origin}{relative}")
    } else {
        let dir = base.rsplitn(2, '/').last().unwrap_or(base);
        format!("{dir}/{relative}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn junta_todas_las_fuentes() {
        let js = r#"var links={"hls4":"/stream/abc/master.m3u8","hls2":"https://cdn.x/hls2/master.m3u8?t=1","hls3":"https://cdn.y/hls3/master.txt"};jwplayer().setup({sources:[{file:links.hls4||links.hls2}]})"#;
        assert_eq!(
            candidates(js, "https://vibuxer.com/e/em51"),
            vec![
                "https://vibuxer.com/stream/abc/master.m3u8",
                "https://cdn.x/hls2/master.m3u8?t=1",
                "https://cdn.y/hls3/master.txt",
            ]
        );
    }
}
