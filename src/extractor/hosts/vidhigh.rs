//! VidHigh (vidhigh-play.com) y sus espejos (morencius.com/v/… redirige aquí).
//!
//! La página es una SPA; el reproductor hace:
//!   c = AES-128-CBC(slug)  →  GET /api/stream/tracking?c=<hex>&transport=body
//!   respuesta en el header `x-tracking` (o `{"tracking": …}`) = AES-128-CBC(JSON)
//! y del JSON usa `stream.hls`.
//!
//! La clave son los puntos de código de "𝕊𝔼𝕮𝚁𝔼𝚃𝓚𝓔𝓨𝟙𝟚𝟛" en hex, recortados a 32 caracteres (el
//! número de día que el script agrega al final queda fuera del recorte). El IV son los de
//! "🔐🗝🔑🚪🛡⚡" seguidos del hostname en hex, recortado/rellenado a 32.
use async_trait::async_trait;
use std::collections::HashMap;

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use serde_json::Value;

use crate::extractor::base::{
    BaseExtractor, ExtraParams, Extractor, ExtractorError, ExtractorResult,
};

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

const KEY_HEX: &str = "1d54a1d53c1d56e1d6811d53c1d6831d";
const IV_PREFIX: &str = "1f5101f5dd1f5111f6aa1f6e126a1";

const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
    (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36";

pub struct VidHighExtractor(pub BaseExtractor);

impl VidHighExtractor {
    pub fn new(request_headers: HashMap<String, String>, proxy_url: Option<String>) -> Self {
        Self(BaseExtractor::new(request_headers, proxy_url))
    }
}

fn key() -> [u8; 16] {
    let mut k = [0u8; 16];
    k.copy_from_slice(&hex::decode(KEY_HEX).expect("clave hex válida"));
    k
}

fn iv_for(host: &str) -> [u8; 16] {
    let mut s = format!("{IV_PREFIX}{}", hex::encode(host.as_bytes()));
    s.truncate(32);
    while s.len() < 32 {
        s.push('0');
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&hex::decode(&s).unwrap_or_else(|_| vec![0; 16]));
    iv
}

pub fn encrypt_slug(slug: &str, host: &str) -> String {
    let ct = Aes128CbcEnc::new(&key().into(), &iv_for(host).into())
        .encrypt_padded_vec_mut::<Pkcs7>(slug.as_bytes());
    hex::encode(ct)
}

pub fn decrypt_payload(hex_ct: &str, host: &str) -> Result<String, ExtractorError> {
    let mut buf = hex::decode(hex_ct.trim())
        .map_err(|e| ExtractorError::extract(format!("VidHigh: tracking no es hex: {e}")))?;
    let pt = Aes128CbcDec::new(&key().into(), &iv_for(host).into())
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| ExtractorError::extract("VidHigh: no se pudo descifrar la respuesta"))?;
    String::from_utf8(pt.to_vec()).map_err(|e| ExtractorError::extract(format!("VidHigh: {e}")))
}

fn net(e: reqwest::Error) -> ExtractorError {
    ExtractorError::Network(e.to_string())
}

#[async_trait]
impl Extractor for VidHighExtractor {
    fn host_name(&self) -> &'static str {
        "VidHigh"
    }

    async fn extract(
        &self,
        url: &str,
        _extra: &ExtraParams,
    ) -> Result<ExtractorResult, ExtractorError> {
        let client = &self.0.client;

        // Los espejos (morencius.com/v/…) redirigen a vidhigh-play.com/<otro código>: el host y
        // el código buenos son los del final.
        let page = client
            .get(url)
            .header("User-Agent", USER_AGENT)
            .send()
            .await
            .map_err(net)?;
        let final_url = page.url().clone();
        let host = final_url
            .host_str()
            .ok_or_else(|| ExtractorError::extract("VidHigh: URL sin host"))?
            .to_string();
        let slug = final_url
            .path_segments()
            .and_then(|s| s.filter(|p| !p.is_empty()).last())
            .ok_or_else(|| ExtractorError::extract("VidHigh: URL sin código"))?
            .to_string();

        let api = format!(
            "https://{host}/api/stream/tracking?c={}&transport=body",
            encrypt_slug(&slug, &host)
        );
        let resp = client
            .get(&api)
            .header("User-Agent", USER_AGENT)
            .header("Referer", final_url.as_str())
            .header("Accept", "application/json, text/plain, */*")
            .send()
            .await
            .map_err(net)?;
        let tracking = match resp.headers().get("x-tracking").and_then(|v| v.to_str().ok()) {
            Some(t) if !t.is_empty() => t.to_string(),
            _ => {
                let status = resp.status().as_u16();
                let body: Value = resp.json().await.unwrap_or(Value::Null);
                body.get("tracking")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .ok_or_else(|| {
                        ExtractorError::extract(format!("VidHigh: sin tracking (HTTP {status})"))
                    })?
            }
        };

        let json: Value = serde_json::from_str(&decrypt_payload(&tracking, &host)?)
            .map_err(|e| ExtractorError::extract(format!("VidHigh: JSON inválido: {e}")))?;
        let stream = json.get("stream").unwrap_or(&Value::Null);
        let hls = ["hls", "tiktok_alt", "tiktok"]
            .iter()
            .find_map(|k| stream.get(*k).and_then(Value::as_str).filter(|s| !s.is_empty()))
            .map(str::to_string)
            .or_else(|| {
                stream
                    .get("sources")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .and_then(|s| s.get("file"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .ok_or_else(|| ExtractorError::extract("VidHigh: la respuesta no trae stream"))?;

        // El CDN devuelve una página HTML sin el Referer del reproductor.
        let mut headers = self.0.base_headers.clone();
        headers.insert("referer".into(), format!("https://{host}/"));
        headers.insert("origin".into(), format!("https://{host}"));
        headers.insert("user-agent".into(), USER_AGENT.into());

        Ok(ExtractorResult {
            destination_url: hls,
            request_headers: headers,
            mediaflow_endpoint: "hls_manifest_proxy",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cifra_como_el_reproductor() {
        // Valor capturado del sitio (openssl con la misma clave e IV).
        assert_eq!(
            encrypt_slug("VgTvgbj-JJI", "vidhigh-play.com"),
            "3dc64e10634112f840867612b715e6e0"
        );
    }

    #[test]
    fn ida_y_vuelta() {
        let host = "vidhigh-play.com";
        let ct = encrypt_slug("{\"a\":1}", host);
        assert_eq!(decrypt_payload(&ct, host).unwrap(), "{\"a\":1}");
    }
}
