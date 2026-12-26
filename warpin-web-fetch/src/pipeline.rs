use chrono::{DateTime, Utc};
use reqwest::header::HeaderMap;
use scraper::{ElementRef, Html, Node, Selector};
use serde::{Deserialize, Serialize};
use url::Url;
use warpin_harness_core::TrustBoundary;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FetchOutcomeStatus {
    Ok,
    AuthRequired,
    BotChallenge,
    BinaryPassthrough,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExtractedPage {
    pub status: FetchOutcomeStatus,
    pub requested_url: String,
    pub final_url: String,
    pub http_status: u16,
    pub media_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub markdown: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_reason: Option<String>,
    #[serde(skip)]
    pub raw_bytes: Option<Vec<u8>>,
    pub fetched_at: DateTime<Utc>,
    pub trust_boundary: TrustBoundary,
    #[serde(default)]
    pub from_cache: bool,
}

const STRIP_TAGS: &[&str] = &[
    "script", "style", "noscript", "iframe", "svg", "canvas", "template", "nav", "footer",
    "header", "aside", "form", "button",
];

const NOISE_CLASS_ID_TOKENS: &[&str] = &[
    "cookie",
    "consent",
    "advert",
    "ad-slot",
    "ad_slot",
    "sponsor",
    "sidebar",
    "popup",
    "modal",
    "newsletter",
    "social-share",
    "breadcrumb",
];

const BOT_CHALLENGE_MARKERS: &[&str] = &[
    "just a moment...",
    "verify you are human",
    "checking your browser",
    "cf-browser-verification",
    "challenges.cloudflare.com",
    "cf-turnstile",
    "g-recaptcha",
    "h-captcha",
    "hcaptcha",
    "altcha",
    "enable javascript and cookies to continue",
    "attention required! | cloudflare",
    "captcha-delivery",
];

/// Stateless HTML cleanup, Readability-style Markdown extraction, and challenge detection pipeline.
#[derive(Clone, Copy, Debug, Default)]
pub struct ContentPipeline;

impl ContentPipeline {
    pub const fn new() -> Self {
        Self
    }

    pub fn process_response(
        &self,
        requested_url: &Url,
        final_url: &Url,
        status_code: u16,
        headers: &HeaderMap,
        body: &[u8],
    ) -> ExtractedPage {
        let media_type = headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(|s| {
                s.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "application/octet-stream".to_owned());

        let now = Utc::now();

        // Check anti-bot challenge BEFORE generic auth/ok handling (never bypass challenges)
        if let Some(reason) = detect_bot_challenge(status_code, headers, body) {
            return ExtractedPage {
                status: FetchOutcomeStatus::BotChallenge,
                requested_url: requested_url.to_string(),
                final_url: final_url.to_string(),
                http_status: status_code,
                media_type,
                title: None,
                markdown: None,
                challenge_reason: Some(reason),
                raw_bytes: None,
                fetched_at: now,
                trust_boundary: TrustBoundary::UntrustedExternal,
                from_cache: false,
            };
        }

        // Check HTTP 401 / 403 login wall (never bypass auth)
        if status_code == 401 || status_code == 403 || headers.contains_key("www-authenticate") {
            return ExtractedPage {
                status: FetchOutcomeStatus::AuthRequired,
                requested_url: requested_url.to_string(),
                final_url: final_url.to_string(),
                http_status: status_code,
                media_type,
                title: None,
                markdown: None,
                challenge_reason: Some(format!(
                    "HTTP {status_code} authentication/authorization required"
                )),
                raw_bytes: None,
                fetched_at: now,
                trust_boundary: TrustBoundary::UntrustedExternal,
                from_cache: false,
            };
        }

        // Binary passthrough (PDF / image / office / etc.) for handoff to warpin-content-extract
        if !media_type.starts_with("text/")
            && media_type != "application/xhtml+xml"
            && media_type != "application/json"
            && media_type != "application/xml"
        {
            return ExtractedPage {
                status: FetchOutcomeStatus::BinaryPassthrough,
                requested_url: requested_url.to_string(),
                final_url: final_url.to_string(),
                http_status: status_code,
                media_type,
                title: None,
                markdown: None,
                challenge_reason: None,
                raw_bytes: Some(body.to_vec()),
                fetched_at: now,
                trust_boundary: TrustBoundary::UntrustedExternal,
                from_cache: false,
            };
        }

        let text = String::from_utf8_lossy(body);

        if media_type == "text/html" || media_type == "application/xhtml+xml" {
            let (title, markdown) = self.html_to_markdown(&text, Some(final_url));
            return ExtractedPage {
                status: FetchOutcomeStatus::Ok,
                requested_url: requested_url.to_string(),
                final_url: final_url.to_string(),
                http_status: status_code,
                media_type,
                title,
                markdown: Some(markdown),
                challenge_reason: None,
                raw_bytes: None,
                fetched_at: now,
                trust_boundary: TrustBoundary::UntrustedExternal,
                from_cache: false,
            };
        }

        ExtractedPage {
            status: FetchOutcomeStatus::Ok,
            requested_url: requested_url.to_string(),
            final_url: final_url.to_string(),
            http_status: status_code,
            media_type,
            title: None,
            markdown: Some(text.into_owned()),
            challenge_reason: None,
            raw_bytes: None,
            fetched_at: now,
            trust_boundary: TrustBoundary::UntrustedExternal,
            from_cache: false,
        }
    }

    pub fn html_to_markdown(&self, html: &str, base_url: Option<&Url>) -> (Option<String>, String) {
        let doc = Html::parse_document(html);

        let title = Selector::parse("title")
            .ok()
            .and_then(|sel| doc.select(&sel).next())
            .map(|el| normalize_inline_ws(&el.text().collect::<String>()))
            .filter(|t| !t.is_empty());

        let root_el = select_main_content(&doc);
        let mut out = String::new();
        if let Some(el) = root_el {
            render_element(el, base_url, &mut out, false);
        }

        let cleaned = collapse_blank_lines(&out);
        (title, cleaned)
    }
}

fn detect_bot_challenge(status_code: u16, headers: &HeaderMap, body: &[u8]) -> Option<String> {
    if let Some(cf) = headers.get("cf-mitigated").and_then(|v| v.to_str().ok())
        && cf.to_ascii_lowercase().contains("challenge")
    {
        return Some("Cloudflare anti-bot challenge header (cf-mitigated: challenge)".into());
    }
    if headers.contains_key("x-datadome") || headers.contains_key("x-captcha-required") {
        return Some("Anti-bot challenge header detected".into());
    }

    let sample = &body[..body.len().min(32_768)];
    let lower = String::from_utf8_lossy(sample).to_ascii_lowercase();
    for marker in BOT_CHALLENGE_MARKERS {
        if lower.contains(marker) && (matches!(status_code, 403 | 429 | 503) || body.len() < 24_576)
        {
            return Some(format!(
                "Anti-bot / CAPTCHA challenge detected ('{marker}')"
            ));
        }
    }
    None
}

fn select_main_content(doc: &Html) -> Option<ElementRef<'_>> {
    for selector_str in ["article", "main", "[role=\"main\"]", "body"] {
        if let Ok(sel) = Selector::parse(selector_str)
            && let Some(el) = doc.select(&sel).next()
        {
            return Some(el);
        }
    }
    Some(doc.root_element())
}

fn is_noise_element(el: ElementRef<'_>) -> bool {
    let tag = el.value().name();
    if STRIP_TAGS.contains(&tag) {
        return true;
    }
    if el.value().attr("hidden").is_some()
        || el
            .value()
            .attr("aria-hidden")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        return true;
    }
    for attr_name in ["class", "id", "role"] {
        if let Some(val) = el.value().attr(attr_name) {
            let lower = val.to_ascii_lowercase();
            if NOISE_CLASS_ID_TOKENS.iter().any(|tok| lower.contains(tok)) {
                return true;
            }
        }
    }
    false
}

fn render_element(el: ElementRef<'_>, base_url: Option<&Url>, out: &mut String, in_pre: bool) {
    if is_noise_element(el) {
        return;
    }

    let tag = el.value().name();
    match tag {
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
            let level = (tag.as_bytes()[1] - b'0') as usize;
            let text = collect_inline(el, base_url);
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                ensure_blank_line(out);
                out.push_str(&"#".repeat(level));
                out.push(' ');
                out.push_str(trimmed);
                out.push_str("\n\n");
            }
        }
        "p" => {
            let text = collect_inline(el, base_url);
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                ensure_blank_line(out);
                out.push_str(trimmed);
                out.push_str("\n\n");
            }
        }
        "pre" => {
            let code = el.text().collect::<String>();
            let trimmed = code.trim_matches('\n');
            if !trimmed.is_empty() {
                ensure_blank_line(out);
                out.push_str("```\n");
                out.push_str(trimmed);
                out.push_str("\n```\n\n");
            }
        }
        "blockquote" => {
            let mut inner = String::new();
            for child in el.children() {
                if let Some(child_el) = ElementRef::wrap(child) {
                    render_element(child_el, base_url, &mut inner, false);
                } else if let Node::Text(t) = child.value() {
                    inner.push_str(t);
                }
            }
            let cleaned = collapse_blank_lines(&inner);
            if !cleaned.is_empty() {
                ensure_blank_line(out);
                for line in cleaned.lines() {
                    out.push_str("> ");
                    out.push_str(line);
                    out.push('\n');
                }
                out.push('\n');
            }
        }
        "ul" | "ol" => {
            ensure_blank_line(out);
            let ordered = tag == "ol";
            let mut idx = 1usize;
            for child in el.children() {
                if let Some(child_el) = ElementRef::wrap(child)
                    && child_el.value().name() == "li"
                {
                    let item = collect_inline(child_el, base_url);
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        if ordered {
                            out.push_str(&format!("{idx}. {trimmed}\n"));
                            idx += 1;
                        } else {
                            out.push_str(&format!("- {trimmed}\n"));
                        }
                    }
                }
            }
            out.push('\n');
        }
        "hr" => {
            ensure_blank_line(out);
            out.push_str("---\n\n");
        }
        "table" => {
            render_table(el, base_url, out);
        }
        _ => {
            for child in el.children() {
                match child.value() {
                    Node::Element(_) => {
                        if let Some(child_el) = ElementRef::wrap(child) {
                            render_element(child_el, base_url, out, in_pre);
                        }
                    }
                    Node::Text(t) => {
                        if in_pre {
                            out.push_str(t);
                        } else {
                            let norm = normalize_inline_ws(t);
                            if !norm.is_empty() {
                                out.push_str(&norm);
                                out.push(' ');
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

fn collect_inline(el: ElementRef<'_>, base_url: Option<&Url>) -> String {
    let mut buf = String::new();
    collect_inline_into(el, base_url, &mut buf);
    normalize_inline_ws(&buf)
}

fn collect_inline_into(el: ElementRef<'_>, base_url: Option<&Url>, buf: &mut String) {
    if is_noise_element(el) {
        return;
    }
    for child in el.children() {
        match child.value() {
            Node::Text(t) => buf.push_str(t),
            Node::Element(_) => {
                if let Some(child_el) = ElementRef::wrap(child) {
                    if is_noise_element(child_el) {
                        continue;
                    }
                    match child_el.value().name() {
                        "a" => {
                            let label = collect_inline(child_el, base_url);
                            if let Some(href) = child_el.value().attr("href").map(str::trim)
                                && !href.is_empty()
                                && !href.to_ascii_lowercase().starts_with("javascript:")
                            {
                                let resolved = match base_url {
                                    Some(base) => base
                                        .join(href)
                                        .map(|u| u.to_string())
                                        .unwrap_or_else(|_| href.to_owned()),
                                    None => href.to_owned(),
                                };
                                if !label.is_empty() {
                                    buf.push_str(&format!("[{label}]({resolved})"));
                                }
                            } else {
                                buf.push_str(&label);
                            }
                        }
                        "code" => {
                            let code = child_el.text().collect::<String>();
                            let trimmed = code.trim();
                            if !trimmed.is_empty() {
                                buf.push('`');
                                buf.push_str(trimmed);
                                buf.push('`');
                            }
                        }
                        "br" => buf.push('\n'),
                        _ => collect_inline_into(child_el, base_url, buf),
                    }
                }
            }
            _ => {}
        }
    }
}

fn render_table(table: ElementRef<'_>, base_url: Option<&Url>, out: &mut String) {
    let Ok(tr_sel) = Selector::parse("tr") else {
        return;
    };
    let Ok(cell_sel) = Selector::parse("th, td") else {
        return;
    };

    let mut rows: Vec<Vec<String>> = Vec::new();
    for tr in table.select(&tr_sel) {
        let cells: Vec<String> = tr
            .select(&cell_sel)
            .map(|c| collect_inline(c, base_url).replace('|', "\\|"))
            .collect();
        if !cells.is_empty() {
            rows.push(cells);
        }
    }
    if rows.is_empty() {
        return;
    }
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    ensure_blank_line(out);
    for (i, row) in rows.iter().enumerate() {
        out.push('|');
        for c in 0..cols {
            out.push(' ');
            if let Some(val) = row.get(c) {
                out.push_str(val);
            }
            out.push_str(" |");
        }
        out.push('\n');
        if i == 0 {
            out.push('|');
            for _ in 0..cols {
                out.push_str(" --- |");
            }
            out.push('\n');
        }
    }
    out.push('\n');
}

fn ensure_blank_line(out: &mut String) {
    if !out.is_empty() && !out.ends_with("\n\n") {
        if out.ends_with('\n') {
            out.push('\n');
        } else {
            out.push_str("\n\n");
        }
    }
}

fn normalize_inline_ws(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn collapse_blank_lines(input: &str) -> String {
    let mut lines = Vec::new();
    let mut prev_blank = true;
    for raw in input.lines() {
        let trimmed = raw.trim_end();
        if trimmed.is_empty() {
            if !prev_blank {
                lines.push("");
                prev_blank = true;
            }
        } else {
            lines.push(trimmed);
            prev_blank = false;
        }
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    lines.join("\n")
}
