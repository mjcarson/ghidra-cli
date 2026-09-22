pub mod evaluator;
pub mod parser;

use crate::error::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FilterExpr {
    Compare {
        field: String,
        op: CompareOp,
        value: Value,
    },
    StringOp {
        field: String,
        op: StringOp,
        value: String,
    },
    Logical {
        op: LogicalOp,
        exprs: Vec<FilterExpr>,
    },
    Not(Box<FilterExpr>),
    Exists {
        field: String,
        check: ExistenceCheck,
    },
    In {
        field: String,
        values: Vec<Value>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompareOp {
    Equal,
    NotEqual,
    Greater,
    GreaterEqual,
    Less,
    LessEqual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StringOp {
    Contains,   // ~
    StartsWith, // ^
    EndsWith,   // $
    Regex,      // =~
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogicalOp {
    And,
    Or,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExistenceCheck {
    Exists,
    Empty,
    Null,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Value {
    String(String),
    Number(f64),
    Integer(i64),
    Boolean(bool),
    Hex(u64),
}

impl Value {
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Number(n) => Some(*n),
            Value::Integer(i) => Some(*i as f64),
            Value::Hex(h) => Some(*h as f64),
            _ => None,
        }
    }
}

pub struct Filter {
    pub expr: FilterExpr,
}

impl Filter {
    pub fn parse(input: &str) -> Result<Self> {
        parser::parse_filter(input)
    }

    pub fn evaluate(&self, data: &serde_json::Value) -> Result<bool> {
        evaluator::evaluate(&self.expr, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_filter() {
        let filter = Filter::parse("name=test").unwrap();
        assert!(matches!(filter.expr, FilterExpr::Compare { .. }));
    }

    #[test]
    fn test_parse_logical_filter() {
        let filter = Filter::parse("name=test AND size>100").unwrap();
        assert!(matches!(filter.expr, FilterExpr::Logical { .. }));
    }

    // End-to-end parse + evaluate coverage for the operators whose parsing was
    // previously broken (IN, EXISTS/EMPTY/NULL) and for AND/OR precedence.

    #[test]
    fn test_in_operator_end_to_end() {
        let f = Filter::parse("name IN [\"main\", \"init\"]").unwrap();
        assert!(f.evaluate(&serde_json::json!({"name": "main"})).unwrap());
        assert!(!f.evaluate(&serde_json::json!({"name": "other"})).unwrap());
    }

    #[test]
    fn test_exists_end_to_end() {
        let f = Filter::parse("signature EXISTS").unwrap();
        assert!(f
            .evaluate(&serde_json::json!({"signature": "int f()"}))
            .unwrap());
        assert!(!f.evaluate(&serde_json::json!({"name": "f"})).unwrap());
    }

    #[test]
    fn test_null_and_empty_end_to_end() {
        let null = Filter::parse("ns NULL").unwrap();
        assert!(null.evaluate(&serde_json::json!({"ns": null})).unwrap());
        assert!(null.evaluate(&serde_json::json!({"name": "x"})).unwrap()); // missing => null

        let empty = Filter::parse("comment EMPTY").unwrap();
        assert!(empty.evaluate(&serde_json::json!({"comment": ""})).unwrap());
        assert!(!empty
            .evaluate(&serde_json::json!({"comment": "hi"}))
            .unwrap());
    }

    /// `a OR b AND c` must evaluate as `a OR (b AND c)`. With a=true, b=false the
    /// whole expression is true only because of the top-level OR — a
    /// left-to-right `(a OR b) AND c` grouping with c=false would wrongly yield
    /// false.
    #[test]
    fn test_precedence_changes_evaluation() {
        let f = Filter::parse("a=1 OR b=1 AND c=1").unwrap();
        let data = serde_json::json!({"a": 1, "b": 0, "c": 0});
        assert!(
            f.evaluate(&data).unwrap(),
            "a=1 satisfies the OR regardless of the AND group"
        );
    }
}
