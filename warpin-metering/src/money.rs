use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::error::MeteringError;

/// Number of micro-credits per 1 platform Credit (`1 Credit = 1,000,000 micro_credits`).
pub const MICRO_CREDITS_PER_CREDIT: i64 = 1_000_000;

/// Number of fiat micros per 1 major currency unit (`1.00 CNY/USD = 1,000,000 micros`).
pub const FIAT_MICROS_PER_UNIT: i64 = 1_000_000;

/// Parses a strict canonical base-10 integer string into `i64`.
///
/// Rejects empty strings, whitespace, `+` prefix, leading zeros (except `"0"`),
/// `"-0"`, decimal points, scientific notation, underscores, and out-of-range integers.
pub fn parse_decimal_i64(input: &str) -> Result<i64, MeteringError> {
    if input.is_empty() {
        return Err(MeteringError::InvalidDecimalString(
            "empty string".to_string(),
        ));
    }

    let bytes = input.as_bytes();
    let (negative, digits) = if bytes[0] == b'-' {
        (true, &bytes[1..])
    } else {
        (false, bytes)
    };

    if digits.is_empty() {
        return Err(MeteringError::InvalidDecimalString(format!(
            "missing digits in '{input}'"
        )));
    }

    if !digits.iter().all(|b| b.is_ascii_digit()) {
        return Err(MeteringError::InvalidDecimalString(format!(
            "non-decimal character in '{input}'"
        )));
    }

    if digits.len() > 1 && digits[0] == b'0' {
        return Err(MeteringError::InvalidDecimalString(format!(
            "leading zero not allowed in '{input}'"
        )));
    }

    if negative && digits == b"0" {
        return Err(MeteringError::InvalidDecimalString(
            "negative zero is not allowed".to_string(),
        ));
    }

    input.parse::<i64>().map_err(|err| {
        MeteringError::InvalidDecimalString(format!("integer out of i64 range '{input}': {err}"))
    })
}

/// Serde module encoding/decoding an `i64` strictly as a canonical JSON decimal string.
///
/// Rejects JSON numbers (integers or floats), scientific notation, whitespace,
/// and out-of-range values to preserve exact 64-bit integer fidelity across JS/JSON boundaries.
pub mod decimal_string_i64 {
    use super::*;

    pub fn serialize<S>(value: &i64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<i64, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DecimalI64Visitor;

        impl<'de> de::Visitor<'de> for DecimalI64Visitor {
            type Value = i64;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a canonical base-10 integer encoded as a JSON string")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                parse_decimal_i64(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(DecimalI64Visitor)
    }
}

/// Serde module encoding/decoding an `Option<i64>` strictly as an optional JSON decimal string.
pub mod option_decimal_string_i64 {
    use super::*;

    pub fn serialize<S>(value: &Option<i64>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(v) => serializer.serialize_some(&v.to_string()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OptionDecimalI64Visitor;

        impl<'de> de::Visitor<'de> for OptionDecimalI64Visitor {
            type Value = Option<i64>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("null or a canonical base-10 integer encoded as a JSON string")
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(None)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(None)
            }

            fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
            where
                D2: Deserializer<'de>,
            {
                decimal_string_i64::deserialize(deserializer).map(Some)
            }
        }

        deserializer.deserialize_option(OptionDecimalI64Visitor)
    }
}

/// Exact platform credit amount in micro-credits (`1 Credit = 1,000,000 micro_credits`).
///
/// Serializes and deserializes strictly as a JSON decimal string.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MicroCredits(pub i64);

impl MicroCredits {
    pub const ZERO: Self = Self(0);

    pub const fn new(value: i64) -> Self {
        Self(value)
    }

    pub fn from_credits(credits: i64) -> Result<Self, MeteringError> {
        credits
            .checked_mul(MICRO_CREDITS_PER_CREDIT)
            .map(Self)
            .ok_or_else(|| {
                MeteringError::Overflow(format!("credits {credits} * {MICRO_CREDITS_PER_CREDIT}"))
            })
    }

    pub const fn as_i64(self) -> i64 {
        self.0
    }

    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    pub const fn is_negative(self) -> bool {
        self.0 < 0
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, MeteringError> {
        self.0
            .checked_add(rhs.0)
            .map(Self)
            .ok_or_else(|| MeteringError::Overflow(format!("MicroCredits {} + {}", self.0, rhs.0)))
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, MeteringError> {
        self.0
            .checked_sub(rhs.0)
            .map(Self)
            .ok_or_else(|| MeteringError::Overflow(format!("MicroCredits {} - {}", self.0, rhs.0)))
    }

    pub fn checked_mul(self, factor: i64) -> Result<Self, MeteringError> {
        self.0
            .checked_mul(factor)
            .map(Self)
            .ok_or_else(|| MeteringError::Overflow(format!("MicroCredits {} * {}", self.0, factor)))
    }
}

impl fmt::Display for MicroCredits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for MicroCredits {
    type Err = MeteringError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_decimal_i64(s).map(Self)
    }
}

impl Serialize for MicroCredits {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        decimal_string_i64::serialize(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for MicroCredits {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        decimal_string_i64::deserialize(deserializer).map(Self)
    }
}

/// Exact fiat monetary amount in micros (`1 major unit = 1,000,000 micros`).
///
/// Serializes and deserializes strictly as a JSON decimal string.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FiatMicros(pub i64);

impl FiatMicros {
    pub const ZERO: Self = Self(0);

    pub const fn new(value: i64) -> Self {
        Self(value)
    }

    pub fn from_major_units(units: i64) -> Result<Self, MeteringError> {
        units
            .checked_mul(FIAT_MICROS_PER_UNIT)
            .map(Self)
            .ok_or_else(|| {
                MeteringError::Overflow(format!("fiat units {units} * {FIAT_MICROS_PER_UNIT}"))
            })
    }

    pub const fn as_i64(self) -> i64 {
        self.0
    }

    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    pub const fn is_negative(self) -> bool {
        self.0 < 0
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, MeteringError> {
        self.0
            .checked_add(rhs.0)
            .map(Self)
            .ok_or_else(|| MeteringError::Overflow(format!("FiatMicros {} + {}", self.0, rhs.0)))
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, MeteringError> {
        self.0
            .checked_sub(rhs.0)
            .map(Self)
            .ok_or_else(|| MeteringError::Overflow(format!("FiatMicros {} - {}", self.0, rhs.0)))
    }

    pub fn checked_mul(self, factor: i64) -> Result<Self, MeteringError> {
        self.0
            .checked_mul(factor)
            .map(Self)
            .ok_or_else(|| MeteringError::Overflow(format!("FiatMicros {} * {}", self.0, factor)))
    }
}

impl fmt::Display for FiatMicros {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for FiatMicros {
    type Err = MeteringError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_decimal_i64(s).map(Self)
    }
}

impl Serialize for FiatMicros {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        decimal_string_i64::serialize(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for FiatMicros {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        decimal_string_i64::deserialize(deserializer).map(Self)
    }
}

/// Validated uppercase ISO-4217 currency code (e.g. `CNY`, `USD`, `EUR`) or `CREDITS`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CurrencyCode(String);

impl CurrencyCode {
    pub const CREDITS_STR: &'static str = "CREDITS";

    /// Validates that `code` is either `"CREDITS"` or a 3-letter uppercase ASCII ISO-4217 code.
    pub fn new(code: impl Into<String>) -> Result<Self, MeteringError> {
        let s = code.into();
        if Self::is_valid(&s) {
            Ok(Self(s))
        } else {
            Err(MeteringError::InvalidCurrencyCode(s))
        }
    }

    pub fn is_valid(code: &str) -> bool {
        if code == Self::CREDITS_STR {
            return true;
        }
        let bytes = code.as_bytes();
        bytes.len() == 3 && bytes.iter().all(|b| b.is_ascii_uppercase())
    }

    pub fn credits() -> Self {
        Self(Self::CREDITS_STR.to_string())
    }

    pub fn cny() -> Self {
        Self("CNY".to_string())
    }

    pub fn usd() -> Self {
        Self("USD".to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_credits(&self) -> bool {
        self.0 == Self::CREDITS_STR
    }
}

impl fmt::Display for CurrencyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for CurrencyCode {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for CurrencyCode {
    type Err = MeteringError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<&str> for CurrencyCode {
    type Error = MeteringError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<String> for CurrencyCode {
    type Error = MeteringError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl Serialize for CurrencyCode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CurrencyCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(de::Error::custom)
    }
}

/// Exact non-negative rational rate (`numerator / denominator`), enforcing `denominator > 0`
/// and `numerator >= 0`.
///
/// Serializes `numerator` and `denominator` as decimal strings to avoid floating-point loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct RationalRate {
    #[serde(with = "decimal_string_i64")]
    pub numerator: i64,
    #[serde(with = "decimal_string_i64")]
    pub denominator: i64,
}

impl RationalRate {
    /// Creates a validated rational rate (`numerator >= 0`, `denominator > 0`).
    pub fn new(numerator: i64, denominator: i64) -> Result<Self, MeteringError> {
        let rate = Self {
            numerator,
            denominator,
        };
        rate.validate()?;
        Ok(rate)
    }

    pub const fn zero() -> Self {
        Self {
            numerator: 0,
            denominator: 1,
        }
    }

    pub const fn one() -> Self {
        Self {
            numerator: 1,
            denominator: 1,
        }
    }

    pub fn validate(&self) -> Result<(), MeteringError> {
        if self.denominator == 0 {
            return Err(MeteringError::DivisionByZero);
        }
        if self.denominator < 0 {
            return Err(MeteringError::InvalidRate(format!(
                "denominator must be positive, got {}",
                self.denominator
            )));
        }
        if self.numerator < 0 {
            return Err(MeteringError::InvalidRate(format!(
                "numerator must be non-negative, got {}",
                self.numerator
            )));
        }
        Ok(())
    }

    pub const fn is_zero(&self) -> bool {
        self.numerator == 0
    }
}

impl<'de> Deserialize<'de> for RationalRate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawRationalRate {
            #[serde(with = "decimal_string_i64")]
            numerator: i64,
            #[serde(with = "decimal_string_i64")]
            denominator: i64,
        }

        let raw = RawRationalRate::deserialize(deserializer)?;
        Self::new(raw.numerator, raw.denominator).map_err(de::Error::custom)
    }
}

/// Explicit rounding strategy for integer rational scaling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RoundingMode {
    /// Round toward positive infinity (`ceil`).
    Ceiling,
    /// Round toward negative infinity (`floor`).
    Floor,
    /// Round to nearest integer; ties (`rem * 2 == denominator`) round away from zero.
    HalfUp,
    /// Reject any division with a non-zero remainder (`MeteringError::InexactRounding`).
    RejectInexact,
}

/// Computes `round(quantity * rate.numerator / rate.denominator)` using exact `i128` intermediate
/// arithmetic with explicit overflow/underflow checks against `i64::MIN..=i64::MAX`.
///
/// Never silently wraps or truncates.
pub fn checked_mul_div_i128(
    quantity: i64,
    rate: RationalRate,
    rounding: RoundingMode,
) -> Result<i64, MeteringError> {
    rate.validate()?;

    let q = i128::from(quantity);
    let n = i128::from(rate.numerator);
    let d = i128::from(rate.denominator);

    let product = q.checked_mul(n).ok_or_else(|| {
        MeteringError::Overflow(format!(
            "intermediate product {quantity} * {}",
            rate.numerator
        ))
    })?;

    if product == 0 {
        return Ok(0);
    }

    let floor_q = product.div_euclid(d);
    let rem = product.rem_euclid(d); // Always in 0..d since d > 0.

    let rounded: i128 = match rounding {
        RoundingMode::Floor => floor_q,
        RoundingMode::Ceiling => {
            if rem == 0 {
                floor_q
            } else {
                floor_q.checked_add(1).ok_or_else(|| {
                    MeteringError::Overflow("ceiling rounding overflowed i128".to_string())
                })?
            }
        }
        RoundingMode::HalfUp => {
            if product > 0 {
                let twice_rem = rem.checked_mul(2).ok_or_else(|| {
                    MeteringError::Overflow("half-up remainder scaling overflow".to_string())
                })?;
                if twice_rem >= d {
                    floor_q.checked_add(1).ok_or_else(|| {
                        MeteringError::Overflow("half-up rounding overflowed i128".to_string())
                    })?
                } else {
                    floor_q
                }
            } else {
                // Symmetric half-away-from-zero for negative products.
                let trunc_q = product / d;
                let abs_rem = -(product % d);
                let twice_rem = abs_rem.checked_mul(2).ok_or_else(|| {
                    MeteringError::Overflow("half-up remainder scaling overflow".to_string())
                })?;
                if twice_rem >= d {
                    trunc_q.checked_sub(1).ok_or_else(|| {
                        MeteringError::Overflow("half-up rounding underflowed i128".to_string())
                    })?
                } else {
                    trunc_q
                }
            }
        }
        RoundingMode::RejectInexact => {
            if rem != 0 {
                return Err(MeteringError::InexactRounding);
            }
            floor_q
        }
    };

    i64::try_from(rounded).map_err(|_| {
        MeteringError::Overflow(format!(
            "result {rounded} exceeds i64 bounds ({}..={})",
            i64::MIN,
            i64::MAX
        ))
    })
}
