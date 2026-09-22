use super::{CompareOp, ExistenceCheck, Filter, FilterExpr, LogicalOp, StringOp, Value};
use crate::error::{GhidraError, Result};
use pest::Parser;
use pest_derive::Parser;

#[derive(Parser)]
#[grammar = "filter.pest"]
struct FilterParser;

pub fn parse_filter(input: &str) -> Result<Filter> {
    let pairs = FilterParser::parse(Rule::expr, input)
        .map_err(|e| GhidraError::FilterParseError(format!("{}", e)))?;

    let mut expr = None;
    for pair in pairs {
        if pair.as_rule() == Rule::expr {
            for inner in pair.into_inner() {
                if inner.as_rule() == Rule::logical_expr {
                    expr = Some(parse_logical_expr(inner)?);
                }
            }
        }
    }

    expr.map(|e| Filter { expr: e })
        .ok_or_else(|| GhidraError::FilterParseError("Empty expression".to_string()))
}

fn parse_logical_expr(pair: pest::iterators::Pair<Rule>) -> Result<FilterExpr> {
    let mut terms = Vec::new();
    let mut ops = Vec::new();

    for inner in pair.into_inner() {
        match inner.as_rule() {
            Rule::logical_term => {
                terms.push(parse_logical_term(inner)?);
            }
            Rule::logical_op => {
                let op_str = inner.as_str();
                let op = match op_str {
                    "AND" | "&&" => LogicalOp::And,
                    "OR" | "||" => LogicalOp::Or,
                    _ => {
                        return Err(GhidraError::FilterParseError(format!(
                            "Unknown operator: {}",
                            op_str
                        )))
                    }
                };
                ops.push(op);
            }
            _ => {}
        }
    }

    if terms.is_empty() {
        return Err(GhidraError::FilterParseError(
            "No terms in logical expression".to_string(),
        ));
    }

    if terms.len() == 1 {
        return Ok(terms.into_iter().next().unwrap());
    }

    // Build the expression tree respecting precedence: AND binds tighter than OR.
    // First fold each run of AND-connected terms into an And group, then combine
    // those groups with OR. So `a OR b AND c` groups as `a OR (b AND c)`, and
    // `a AND b OR c AND d` as `(a AND b) OR (c AND d)`.
    let mut or_groups: Vec<FilterExpr> = Vec::new();
    let mut current_and: Vec<FilterExpr> = vec![terms[0].clone()];

    for (i, op) in ops.iter().enumerate() {
        match op {
            LogicalOp::And => current_and.push(terms[i + 1].clone()),
            LogicalOp::Or => {
                or_groups.push(fold_and(std::mem::take(&mut current_and)));
                current_and.push(terms[i + 1].clone());
            }
        }
    }
    or_groups.push(fold_and(current_and));

    if or_groups.len() == 1 {
        Ok(or_groups.into_iter().next().unwrap())
    } else {
        Ok(FilterExpr::Logical {
            op: LogicalOp::Or,
            exprs: or_groups,
        })
    }
}

/// Combine a run of AND-connected terms into a single expression: the term
/// itself when there is only one, otherwise an `And` [`FilterExpr::Logical`].
fn fold_and(mut terms: Vec<FilterExpr>) -> FilterExpr {
    if terms.len() == 1 {
        terms.pop().unwrap()
    } else {
        FilterExpr::Logical {
            op: LogicalOp::And,
            exprs: terms,
        }
    }
}

fn parse_logical_term(pair: pest::iterators::Pair<Rule>) -> Result<FilterExpr> {
    for inner in pair.into_inner() {
        match inner.as_rule() {
            Rule::logical_not => {
                return parse_logical_not(inner);
            }
            Rule::logical_expr => {
                return parse_logical_expr(inner);
            }
            Rule::comparison => {
                return parse_comparison(inner);
            }
            _ => {}
        }
    }
    Err(GhidraError::FilterParseError(
        "Invalid logical term".to_string(),
    ))
}

fn parse_logical_not(pair: pest::iterators::Pair<Rule>) -> Result<FilterExpr> {
    for inner in pair.into_inner() {
        if inner.as_rule() == Rule::logical_term {
            let term = parse_logical_term(inner)?;
            return Ok(FilterExpr::Not(Box::new(term)));
        }
    }
    Err(GhidraError::FilterParseError(
        "Invalid NOT expression".to_string(),
    ))
}

fn parse_comparison(pair: pest::iterators::Pair<Rule>) -> Result<FilterExpr> {
    let mut field = None;
    let mut op = None;
    let mut value = None;
    let mut string_op = None;
    let mut existence = None;
    let mut in_values = None;

    for inner in pair.into_inner() {
        match inner.as_rule() {
            Rule::field => {
                field = Some(inner.as_str().to_string());
            }
            Rule::compare_op => {
                let op_str = inner.as_str();
                op = Some(match op_str {
                    "=" => CompareOp::Equal,
                    "!=" => CompareOp::NotEqual,
                    ">" => CompareOp::Greater,
                    ">=" => CompareOp::GreaterEqual,
                    "<" => CompareOp::Less,
                    "<=" => CompareOp::LessEqual,
                    _ => {
                        return Err(GhidraError::FilterParseError(format!(
                            "Unknown compare op: {}",
                            op_str
                        )))
                    }
                });
            }
            Rule::string_op => {
                let op_str = inner.as_str();
                string_op = Some(match op_str {
                    "~" => StringOp::Contains,
                    "^" => StringOp::StartsWith,
                    "$" => StringOp::EndsWith,
                    "=~" => StringOp::Regex,
                    _ => {
                        return Err(GhidraError::FilterParseError(format!(
                            "Unknown string op: {}",
                            op_str
                        )))
                    }
                });
            }
            Rule::value => {
                value = Some(parse_value(inner)?);
            }
            Rule::string_value => {
                value = Some(parse_value(inner)?);
            }
            Rule::existence_check => {
                // `existence_check = { field ~ ("EXISTS" | "EMPTY" | "NULL") }`.
                // The keyword is a literal (not its own rule), so descend for the
                // nested `field` and read the keyword from the node's trailing
                // token rather than matching the whole node text.
                let text = inner.as_str().trim_end();
                for sub in inner.clone().into_inner() {
                    if sub.as_rule() == Rule::field {
                        field = Some(sub.as_str().to_string());
                    }
                }
                let check = if text.ends_with("EXISTS") {
                    ExistenceCheck::Exists
                } else if text.ends_with("EMPTY") {
                    ExistenceCheck::Empty
                } else if text.ends_with("NULL") {
                    ExistenceCheck::Null
                } else {
                    return Err(GhidraError::FilterParseError(format!(
                        "Unknown existence check: {}",
                        text
                    )));
                };
                existence = Some(check);
            }
            Rule::in_check => {
                // `in_check = { field ~ "IN" ~ "[" ~ value_list ~ "]" }`. Descend
                // to pull the nested `field` and each value in `value_list`.
                for sub in inner.into_inner() {
                    match sub.as_rule() {
                        Rule::field => field = Some(sub.as_str().to_string()),
                        Rule::value_list => {
                            let mut values = Vec::new();
                            for val_pair in sub.into_inner() {
                                if val_pair.as_rule() == Rule::value {
                                    values.push(parse_value(val_pair)?);
                                }
                            }
                            in_values = Some(values);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    let field = field.ok_or_else(|| GhidraError::FilterParseError("Missing field".to_string()))?;

    if let Some(existence_check) = existence {
        return Ok(FilterExpr::Exists {
            field,
            check: existence_check,
        });
    }

    if let Some(values) = in_values {
        return Ok(FilterExpr::In { field, values });
    }

    if let Some(str_op) = string_op {
        let val =
            value.ok_or_else(|| GhidraError::FilterParseError("Missing value".to_string()))?;
        let val_str = match val {
            Value::String(s) => s,
            _ => {
                return Err(GhidraError::FilterParseError(
                    "String operation requires string value".to_string(),
                ))
            }
        };
        return Ok(FilterExpr::StringOp {
            field,
            op: str_op,
            value: val_str,
        });
    }

    if let Some(cmp_op) = op {
        let val =
            value.ok_or_else(|| GhidraError::FilterParseError("Missing value".to_string()))?;
        return Ok(FilterExpr::Compare {
            field,
            op: cmp_op,
            value: val,
        });
    }

    Err(GhidraError::FilterParseError(
        "Invalid comparison".to_string(),
    ))
}

fn parse_value(pair: pest::iterators::Pair<Rule>) -> Result<Value> {
    for inner in pair.into_inner() {
        match inner.as_rule() {
            Rule::number => {
                let num_str = inner.as_str();
                if num_str.contains('.') {
                    let num = num_str.parse::<f64>().map_err(|_| {
                        GhidraError::FilterParseError(format!("Invalid number: {}", num_str))
                    })?;
                    return Ok(Value::Number(num));
                } else {
                    let num = num_str.parse::<i64>().map_err(|_| {
                        GhidraError::FilterParseError(format!("Invalid integer: {}", num_str))
                    })?;
                    return Ok(Value::Integer(num));
                }
            }
            Rule::hex_number => {
                let hex_str = inner.as_str().trim_start_matches("0x");
                let num = u64::from_str_radix(hex_str, 16).map_err(|_| {
                    GhidraError::FilterParseError(format!("Invalid hex number: {}", inner.as_str()))
                })?;
                return Ok(Value::Hex(num));
            }
            Rule::boolean => {
                let bool_str = inner.as_str().to_lowercase();
                return Ok(Value::Boolean(bool_str == "true"));
            }
            Rule::quoted_string => {
                let s = inner.as_str();
                let s = s.trim_matches(|c| c == '"' || c == '\'');
                return Ok(Value::String(s.to_string()));
            }
            Rule::identifier => {
                return Ok(Value::String(inner.as_str().to_string()));
            }
            _ => {}
        }
    }
    Err(GhidraError::FilterParseError("Invalid value".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple() {
        let filter = parse_filter("name=test").unwrap();
        assert!(matches!(filter.expr, FilterExpr::Compare { .. }));
    }

    #[test]
    fn test_parse_and() {
        let filter = parse_filter("name=test AND size>100").unwrap();
        assert!(matches!(filter.expr, FilterExpr::Logical { .. }));
    }

    #[test]
    fn test_parse_hex() {
        let filter = parse_filter("address=0x401000").unwrap();
        if let FilterExpr::Compare { value, .. } = filter.expr {
            assert!(matches!(value, Value::Hex(0x401000)));
        } else {
            panic!("Expected Compare expression");
        }
    }

    #[test]
    fn test_parse_in_operator() {
        let filter = parse_filter("name IN [\"main\", \"init\"]").unwrap();
        match filter.expr {
            FilterExpr::In { field, values } => {
                assert_eq!(field, "name");
                assert_eq!(values.len(), 2);
                assert_eq!(values[0], Value::String("main".to_string()));
                assert_eq!(values[1], Value::String("init".to_string()));
            }
            other => panic!("Expected In expression, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_in_operator_numbers() {
        let filter = parse_filter("size IN [10, 20, 0x30]").unwrap();
        match filter.expr {
            FilterExpr::In { field, values } => {
                assert_eq!(field, "size");
                assert_eq!(
                    values,
                    vec![Value::Integer(10), Value::Integer(20), Value::Hex(0x30)]
                );
            }
            other => panic!("Expected In expression, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_existence_checks() {
        for (input, expected) in [
            ("signature EXISTS", ExistenceCheck::Exists),
            ("comment EMPTY", ExistenceCheck::Empty),
            ("namespace NULL", ExistenceCheck::Null),
        ] {
            let filter = parse_filter(input).unwrap();
            match filter.expr {
                FilterExpr::Exists { field, check } => {
                    assert!(!field.is_empty(), "field parsed for {input:?}");
                    assert_eq!(check, expected, "check for {input:?}");
                }
                other => panic!("Expected Exists for {input:?}, got {:?}", other),
            }
        }
    }

    /// AND must bind tighter than OR: `a OR b AND c` parses as `a OR (b AND c)`,
    /// i.e. a top-level OR whose second operand is an AND group.
    #[test]
    fn test_and_binds_tighter_than_or() {
        let filter = parse_filter("a=1 OR b=2 AND c=3").unwrap();
        match filter.expr {
            FilterExpr::Logical {
                op: LogicalOp::Or,
                exprs,
            } => {
                assert_eq!(exprs.len(), 2, "top level OR has two operands");
                assert!(
                    matches!(&exprs[0], FilterExpr::Compare { .. }),
                    "first OR operand is the bare `a=1`"
                );
                match &exprs[1] {
                    FilterExpr::Logical {
                        op: LogicalOp::And,
                        exprs: and_exprs,
                    } => {
                        assert_eq!(and_exprs.len(), 2, "the AND group holds b=2 and c=3");
                    }
                    other => panic!("Expected AND group as second OR operand, got {:?}", other),
                }
            }
            other => panic!("Expected top-level OR, got {:?}", other),
        }
    }

    /// `a AND b OR c AND d` parses as `(a AND b) OR (c AND d)`.
    #[test]
    fn test_precedence_groups_both_sides() {
        let filter = parse_filter("a=1 AND b=2 OR c=3 AND d=4").unwrap();
        match filter.expr {
            FilterExpr::Logical {
                op: LogicalOp::Or,
                exprs,
            } => {
                assert_eq!(exprs.len(), 2);
                for grp in &exprs {
                    assert!(
                        matches!(
                            grp,
                            FilterExpr::Logical {
                                op: LogicalOp::And,
                                ..
                            }
                        ),
                        "each OR operand is an AND group, got {:?}",
                        grp
                    );
                }
            }
            other => panic!("Expected top-level OR of two AND groups, got {:?}", other),
        }
    }

    /// A pure AND chain stays a single flat AND group (no OR wrapper).
    #[test]
    fn test_pure_and_chain_is_single_group() {
        let filter = parse_filter("a=1 AND b=2 AND c=3").unwrap();
        match filter.expr {
            FilterExpr::Logical {
                op: LogicalOp::And,
                exprs,
            } => assert_eq!(exprs.len(), 3),
            other => panic!("Expected a single AND group of 3, got {:?}", other),
        }
    }
}
