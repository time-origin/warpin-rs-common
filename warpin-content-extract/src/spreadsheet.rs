use std::io::Cursor;

use calamine::{Data, Reader, open_workbook_auto_from_rs};
use serde_json::{Value, json};
use warpin_harness_core::{
    AttachmentKind, DEFAULT_SPREADSHEET_MAX_CELLS, HARD_SPREADSHEET_MAX_CELLS, ProbeMetadata,
    ReadWindowOptions, SpreadsheetLayer, SpreadsheetWindowOptions,
};

use crate::text::decode_text_bytes;
use crate::zip_guard::validate_zip_archive_guarded;
use crate::{ExtractError, ExtractInput, ExtractResult, ExtractStatus, FileExtractor, SniffResult};

/// Zero-indexed inclusive spreadsheet cell range parsed from A1 notation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct A1Range {
    pub start_row: usize,
    pub start_col: usize,
    pub end_row: usize,
    pub end_col: usize,
}

fn parse_a1_cell(cell: &str) -> Result<(usize, usize), ExtractError> {
    let trimmed = cell.trim();
    if trimmed.is_empty() {
        return Err(ExtractError::InvalidWindow(
            "empty A1 cell reference".into(),
        ));
    }
    let split = trimmed
        .find(|c: char| c.is_ascii_digit())
        .ok_or_else(|| ExtractError::InvalidWindow(format!("missing row number in '{trimmed}'")))?;
    let col_part = &trimmed[..split];
    let row_part = &trimmed[split..];
    if col_part.is_empty() || !col_part.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(ExtractError::InvalidWindow(format!(
            "invalid column letters in '{trimmed}'"
        )));
    }
    let mut col: usize = 0;
    for b in col_part.bytes() {
        let digit = (b.to_ascii_uppercase() - b'A') as usize + 1;
        col = col
            .checked_mul(26)
            .and_then(|v| v.checked_add(digit))
            .ok_or_else(|| ExtractError::InvalidWindow("column index overflow".into()))?;
    }
    let row: usize = row_part
        .parse()
        .map_err(|_| ExtractError::InvalidWindow(format!("invalid row number in '{trimmed}'")))?;
    if row == 0 {
        return Err(ExtractError::InvalidWindow("A1 rows are 1-indexed".into()));
    }
    Ok((row - 1, col - 1))
}

pub fn parse_a1_range(spec: &str) -> Result<A1Range, ExtractError> {
    let trimmed = spec.trim();
    if let Some((left, right)) = trimmed.split_once(':') {
        let (start_row, start_col) = parse_a1_cell(left)?;
        let (end_row, end_col) = parse_a1_cell(right)?;
        if end_row < start_row || end_col < start_col {
            return Err(ExtractError::InvalidWindow(format!(
                "inverted A1 range '{trimmed}'"
            )));
        }
        Ok(A1Range {
            start_row,
            start_col,
            end_row,
            end_col,
        })
    } else {
        let (row, col) = parse_a1_cell(trimmed)?;
        Ok(A1Range {
            start_row: row,
            start_col: col,
            end_row: row,
            end_col: col,
        })
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SpreadsheetExtractor;

impl SpreadsheetExtractor {
    pub const fn new() -> Self {
        Self
    }
}

fn format_cell_value(cell: &Data) -> String {
    match cell {
        Data::Empty => String::new(),
        Data::String(s) => s.clone(),
        Data::Float(f) => {
            if f.fract() == 0.0 && f.abs() < 1e15 {
                format!("{}", *f as i64)
            } else {
                format!("{f}")
            }
        }
        Data::Int(i) => i.to_string(),
        Data::Bool(b) => b.to_string(),
        Data::Error(e) => format!("#{e:?}"),
        Data::DateTime(dt) => format!("{dt}"),
        Data::DateTimeIso(s) | Data::DurationIso(s) => s.clone(),
    }
}

fn col_index_to_letters(mut col: usize) -> String {
    let mut out = Vec::new();
    loop {
        let rem = col % 26;
        out.push((b'A' + rem as u8) as char);
        if col < 26 {
            break;
        }
        col = col / 26 - 1;
    }
    out.into_iter().rev().collect()
}

fn extract_csv(
    sniff: &SniffResult,
    bytes: &[u8],
    opts: &SpreadsheetWindowOptions,
    max_cells: usize,
    a1: Option<A1Range>,
) -> Result<ExtractResult, ExtractError> {
    let (decoded, encoding) = decode_text_bytes(bytes);
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(Cursor::new(decoded.as_bytes()));

    let mut rows_out: Vec<Vec<String>> = Vec::new();
    let mut emitted_cells = 0usize;
    let mut truncated = false;
    let mut next_row_1based: Option<usize> = None;
    let mut total_rows_seen = 0usize;

    for (row_idx, record) in reader.records().enumerate() {
        let rec =
            record.map_err(|e| ExtractError::MalformedContent(format!("csv parse error: {e}")))?;
        total_rows_seen = row_idx + 1;

        if let Some(range) = a1 {
            if row_idx < range.start_row {
                continue;
            }
            if row_idx > range.end_row {
                break;
            }
        }

        let row_vals: Vec<String> = if let Some(range) = a1 {
            (range.start_col..=range.end_col)
                .map(|c| rec.get(c).unwrap_or("").to_owned())
                .collect()
        } else {
            rec.iter().map(str::to_owned).collect()
        };

        let row_cell_count = row_vals.len().max(1);
        if !rows_out.is_empty() && emitted_cells + row_cell_count > max_cells {
            truncated = true;
            next_row_1based = Some(row_idx + 1);
            break;
        }
        if rows_out.is_empty() && row_cell_count > max_cells {
            let sliced = row_vals.into_iter().take(max_cells).collect::<Vec<_>>();
            emitted_cells += sliced.len();
            rows_out.push(sliced);
            truncated = true;
            next_row_1based = Some(row_idx + 2);
            break;
        }

        emitted_cells += row_cell_count;
        rows_out.push(row_vals);
    }

    let mut md = String::from("### Sheet: CSV\n");
    for row in &rows_out {
        md.push('|');
        for cell in row {
            md.push(' ');
            md.push_str(&cell.replace('|', "\\|"));
            md.push_str(" |");
        }
        md.push('\n');
    }

    let mut probe = ProbeMetadata::new(
        AttachmentKind::Spreadsheet,
        &sniff.media_type,
        bytes.len() as u64,
    );
    probe.sheet_names = vec!["CSV".to_owned()];
    probe.encoding = Some(encoding.to_owned());

    let next_cursor = next_row_1based.map(|r| format!("row:{r}"));
    Ok(ExtractResult {
        status: if truncated {
            ExtractStatus::Truncated
        } else {
            ExtractStatus::Ok
        },
        probe,
        content_text: Some(md),
        structured: json!({
            "sheet_name": "CSV",
            "emitted_rows": rows_out.len(),
            "emitted_cells": emitted_cells,
            "rows_scanned": total_rows_seen,
            "rows": rows_out,
            "visible_cells": opts.visible_cells,
        }),
        multimodal_parts: Vec::new(),
        truncated,
        next_cursor,
    })
}

fn guard_zip_backed_workbook(bytes: &[u8]) -> Result<(), ExtractError> {
    if bytes.len() >= 4
        && bytes[0] == b'P'
        && bytes[1] == b'K'
        && matches!((bytes[2], bytes[3]), (3, 4) | (5, 6) | (7, 8))
    {
        validate_zip_archive_guarded(bytes)?;
    }
    Ok(())
}

fn extract_workbook(
    sniff: &SniffResult,
    bytes: &[u8],
    opts: &SpreadsheetWindowOptions,
    max_cells: usize,
    a1: Option<A1Range>,
) -> Result<ExtractResult, ExtractError> {
    guard_zip_backed_workbook(bytes)?;
    let mut workbook = open_workbook_auto_from_rs(Cursor::new(bytes))
        .map_err(|e| ExtractError::MalformedContent(format!("spreadsheet open failed: {e}")))?;

    let sheet_names = workbook.sheet_names();
    if sheet_names.is_empty() {
        return Err(ExtractError::MalformedContent(
            "spreadsheet contains no worksheets".into(),
        ));
    }

    // Build workbook summary across sheets
    let mut sheets_summary: Vec<Value> = Vec::with_capacity(sheet_names.len());
    for (idx, name) in sheet_names.iter().enumerate() {
        let dims = workbook
            .worksheet_range(name)
            .ok()
            .map(|r| (r.height(), r.width()))
            .unwrap_or((0, 0));
        sheets_summary.push(json!({
            "index": idx + 1,
            "name": name,
            "rows": dims.0,
            "cols": dims.1,
        }));
    }

    let selected_name = if let Some(req_name) = &opts.sheet_name {
        sheet_names
            .iter()
            .find(|n| *n == req_name)
            .cloned()
            .ok_or_else(|| ExtractError::InvalidWindow(format!("sheet '{req_name}' not found")))?
    } else {
        let idx = opts.sheet_index.unwrap_or(1);
        if idx == 0 || idx > sheet_names.len() {
            return Err(ExtractError::InvalidWindow(format!(
                "sheet_index {idx} out of range (1..={})",
                sheet_names.len()
            )));
        }
        sheet_names[idx - 1].clone()
    };

    let want_data = opts.layers.is_empty() || opts.layers.contains(&SpreadsheetLayer::Data);
    let want_formulas = opts.layers.contains(&SpreadsheetLayer::Formulas);

    let data_range = workbook
        .worksheet_range(&selected_name)
        .map_err(|e| ExtractError::MalformedContent(format!("worksheet read failed: {e}")))?;
    let formula_range = if want_formulas {
        workbook.worksheet_formula(&selected_name).ok()
    } else {
        None
    };

    let (base_row, base_col) = data_range
        .start()
        .map(|(r, c)| (r as usize, c as usize))
        .unwrap_or((0, 0));
    let (end_row_abs, end_col_abs) = data_range
        .end()
        .map(|(r, c)| (r as usize, c as usize))
        .unwrap_or((0, 0));

    let (r_start, c_start, r_end, c_end) = match a1 {
        Some(range) => (
            range.start_row,
            range.start_col,
            range.end_row,
            range.end_col,
        ),
        None => (base_row, base_col, end_row_abs, end_col_abs),
    };

    let mut md = format!("### Sheet: {selected_name}\n");
    let mut rows_json: Vec<Vec<String>> = Vec::new();
    let mut formulas_json: Vec<Value> = Vec::new();
    let mut emitted_cells = 0usize;
    let mut truncated = false;
    let mut next_row_1based: Option<usize> = None;

    if data_range.height() > 0 && data_range.width() > 0 {
        for abs_r in r_start..=r_end {
            let cols_in_row = c_end.saturating_sub(c_start) + 1;
            if !rows_json.is_empty() && emitted_cells + cols_in_row > max_cells {
                truncated = true;
                next_row_1based = Some(abs_r + 1);
                break;
            }
            let mut row_vals = Vec::with_capacity(cols_in_row);
            for abs_c in c_start..=c_end {
                let val_str = if want_data {
                    data_range
                        .get_value((abs_r as u32, abs_c as u32))
                        .map(format_cell_value)
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                let formula_str = formula_range
                    .as_ref()
                    .and_then(|fr| fr.get_value((abs_r as u32, abs_c as u32)))
                    .filter(|f| !f.is_empty());

                let cell_display = match (want_data, formula_str) {
                    (true, Some(f)) => {
                        let a1_coord = format!("{}{}", col_index_to_letters(abs_c), abs_r + 1);
                        formulas_json.push(json!({
                            "cell": a1_coord,
                            "formula": format!("={f}"),
                            "value": val_str,
                        }));
                        format!("{val_str} [={f}]")
                    }
                    (false, Some(f)) => {
                        let a1_coord = format!("{}{}", col_index_to_letters(abs_c), abs_r + 1);
                        formulas_json.push(json!({
                            "cell": a1_coord,
                            "formula": format!("={f}"),
                        }));
                        format!("={f}")
                    }
                    _ => val_str,
                };
                row_vals.push(cell_display);
            }
            emitted_cells += row_vals.len();
            md.push('|');
            for cell in &row_vals {
                md.push(' ');
                md.push_str(&cell.replace('|', "\\|"));
                md.push_str(" |");
            }
            md.push('\n');
            rows_json.push(row_vals);
        }
    }

    let mut probe = ProbeMetadata::new(
        AttachmentKind::Spreadsheet,
        &sniff.media_type,
        bytes.len() as u64,
    );
    probe.sheet_names = sheet_names;

    let next_cursor = next_row_1based.map(|r| {
        format!(
            "{}{}:{}{}",
            col_index_to_letters(c_start),
            r,
            col_index_to_letters(c_end),
            r_end + 1
        )
    });

    Ok(ExtractResult {
        status: if truncated {
            ExtractStatus::Truncated
        } else {
            ExtractStatus::Ok
        },
        probe,
        content_text: Some(md),
        structured: json!({
            "sheets": sheets_summary,
            "selected_sheet": selected_name,
            "emitted_rows": rows_json.len(),
            "emitted_cells": emitted_cells,
            "rows": rows_json,
            "formulas": formulas_json,
        }),
        multimodal_parts: Vec::new(),
        truncated,
        next_cursor,
    })
}

impl FileExtractor for SpreadsheetExtractor {
    fn name(&self) -> &'static str {
        "spreadsheet"
    }

    fn supports(&self, sniff: &SniffResult) -> bool {
        sniff.attachment_kind == AttachmentKind::Spreadsheet
    }

    fn probe(&self, sniff: &SniffResult, bytes: &[u8]) -> Result<ProbeMetadata, ExtractError> {
        let mut probe = ProbeMetadata::new(
            AttachmentKind::Spreadsheet,
            &sniff.media_type,
            bytes.len() as u64,
        );
        if sniff.media_type == "text/csv" {
            probe.sheet_names = vec!["CSV".to_owned()];
        } else {
            guard_zip_backed_workbook(bytes)?;
            let workbook = open_workbook_auto_from_rs(Cursor::new(bytes)).map_err(|e| {
                ExtractError::MalformedContent(format!("spreadsheet open failed: {e}"))
            })?;
            probe.sheet_names = workbook.sheet_names();
        }
        Ok(probe)
    }

    fn extract(
        &self,
        sniff: &SniffResult,
        input: &ExtractInput<'_>,
    ) -> Result<ExtractResult, ExtractError> {
        let opts = match &input.window {
            Some(ReadWindowOptions::Spreadsheet(s)) => s.clone(),
            Some(_) => {
                return Err(ExtractError::InvalidWindow(
                    "expected spreadsheet ReadWindowOptions for spreadsheet extractor".into(),
                ));
            }
            None => SpreadsheetWindowOptions::default(),
        };

        let max_cells = opts
            .max_cells
            .unwrap_or(DEFAULT_SPREADSHEET_MAX_CELLS)
            .min(HARD_SPREADSHEET_MAX_CELLS);
        let a1 = opts
            .visible_cells
            .as_deref()
            .map(parse_a1_range)
            .transpose()?;

        if sniff.media_type == "text/csv" {
            extract_csv(sniff, input.bytes, &opts, max_cells, a1)
        } else {
            extract_workbook(sniff, input.bytes, &opts, max_cells, a1)
        }
    }
}
