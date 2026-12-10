//! The workspace search pattern subset, with bounded compilation and matching.
use mrml_error::{Result, anyhow};
use mrml_runtime::Vector;

const MAX_PATTERN_BYTES: usize = 512;
pub(super) const WORKSPACE_SEARCH_STATES: usize = 8 * 1024 * 1024;

#[derive(Clone)]
enum Atom {
    Literal(char),
    Any,
    Class {
        ranges: Vector<(char, char)>,
        negated: bool,
    },
}

#[derive(Clone, Copy)]
enum Repeat {
    One,
    ZeroOrOne,
    ZeroOrMore,
    OneOrMore,
}

#[derive(Clone)]
struct Piece {
    atom: Atom,
    repeat: Repeat,
}

pub struct Regex {
    pieces: Vector<Piece>,
    anchored_start: bool,
    anchored_end: bool,
}

impl Regex {
    pub fn new(pattern: &str) -> Result<Self> {
        if pattern.len() > MAX_PATTERN_BYTES {
            return Err(anyhow!("Search pattern exceeds the 512-byte limit"));
        }
        let mut chars = pattern.chars().peekable();
        let anchored_start = matches!(chars.peek(), Some('^'));
        if anchored_start {
            chars.next();
        }
        let mut pieces = Vector::new();
        let mut anchored_end = false;
        while let Some(ch) = chars.next() {
            if ch == '$' && chars.peek().is_none() {
                anchored_end = true;
                break;
            }
            let atom = match ch {
                '.' => Atom::Any,
                '\\' => Atom::Literal(
                    chars
                        .next()
                        .ok_or_else(|| anyhow!("trailing regex escape"))?,
                ),
                '[' => {
                    let negated = matches!(chars.peek(), Some('^'));
                    if negated {
                        chars.next();
                    }
                    let mut class = Vector::new();
                    let mut closed = false;
                    while let Some(item) = chars.next() {
                        if item == ']' {
                            closed = true;
                            break;
                        }
                        let value = if item == '\\' {
                            chars
                                .next()
                                .ok_or_else(|| anyhow!("trailing class escape"))?
                        } else {
                            item
                        };
                        if matches!(chars.peek(), Some('-')) {
                            chars.next();
                            let end = chars
                                .next()
                                .ok_or_else(|| anyhow!("unfinished character range"))?;
                            if value > end {
                                return Err(anyhow!("reversed character range"));
                            }
                            class.push((value, end));
                        } else {
                            class.push((value, value));
                        }
                    }
                    if !closed {
                        return Err(anyhow!("unclosed character class"));
                    }
                    class.sort_unstable_by_key(|&(start, _)| start);
                    let mut ranges: Vector<(char, char)> = Vector::new();
                    for (start, end) in class {
                        if let Some((_, previous_end)) = ranges.last_mut()
                            && start <= *previous_end
                        {
                            *previous_end = (*previous_end).max(end);
                        } else {
                            ranges.push((start, end));
                        }
                    }
                    Atom::Class { ranges, negated }
                }
                '*' | '+' | '?' => return Err(anyhow!("regex quantifier has no preceding atom")),
                other => Atom::Literal(other),
            };
            let repeat = match chars.peek() {
                Some('*') => {
                    chars.next();
                    Repeat::ZeroOrMore
                }
                Some('+') => {
                    chars.next();
                    Repeat::OneOrMore
                }
                Some('?') => {
                    chars.next();
                    Repeat::ZeroOrOne
                }
                _ => Repeat::One,
            };
            pieces.push(Piece { atom, repeat });
        }
        Ok(Self {
            pieces,
            anchored_start,
            anchored_end,
        })
    }

    /// Walk the reachable states once per character boundary. The caller
    /// shares the work budget across all lines in one workspace search.
    pub fn is_match(&self, text: &str, remaining: &mut usize) -> Result<bool> {
        let end = self.pieces.len();
        let states = end + 1;
        let mut left = [false; MAX_PATTERN_BYTES + 1];
        let mut right = [false; MAX_PATTERN_BYTES + 1];
        let mut active = &mut left[..states];
        let mut next = &mut right[..states];

        charge(remaining, states)?;
        active[0] = true;
        self.close_empty(active);
        if active[end] && !self.anchored_end {
            return Ok(true);
        }

        for character in text.chars() {
            charge(remaining, states)?;
            next.fill(false);
            next[0] = !self.anchored_start;
            for (index, piece) in self.pieces.iter().enumerate() {
                if active[index] && atom_matches(&piece.atom, character) {
                    next[index + 1] = true;
                    if matches!(piece.repeat, Repeat::ZeroOrMore | Repeat::OneOrMore) {
                        next[index] = true;
                    }
                }
            }
            self.close_empty(next);
            if next[end] && !self.anchored_end {
                return Ok(true);
            }
            core::mem::swap(&mut active, &mut next);
        }
        Ok(active[end])
    }

    fn close_empty(&self, states: &mut [bool]) {
        for (index, piece) in self.pieces.iter().enumerate() {
            if states[index] && matches!(piece.repeat, Repeat::ZeroOrOne | Repeat::ZeroOrMore) {
                states[index + 1] = true;
            }
        }
    }
}

fn charge(remaining: &mut usize, states: usize) -> Result<()> {
    match remaining.checked_sub(states) {
        Some(left) => {
            *remaining = left;
            Ok(())
        }
        None => {
            *remaining = 0;
            Err(anyhow!(
                "Workspace search limit reached; narrow the path or pattern"
            ))
        }
    }
}

fn atom_matches(atom: &Atom, value: char) -> bool {
    match atom {
        Atom::Literal(expected) => *expected == value,
        Atom::Any => true,
        Atom::Class { ranges, negated } => {
            let index = ranges.partition_point(|&(_, end)| end < value);
            ranges.get(index).is_some_and(|&(start, _)| start <= value) != *negated
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(pattern: &str, text: &str) -> bool {
        let mut budget = WORKSPACE_SEARCH_STATES;
        Regex::new(pattern)
            .unwrap()
            .is_match(text, &mut budget)
            .unwrap()
    }

    #[test]
    fn supports_search_anchors_classes_and_quantifiers() {
        assert!(found("g.mm.", "gamma"));
        assert!(found("^ab+c$", "abbbc"));
        assert!(found("[a-z]+[0-9]?", "item7"));
        assert!(!found("^ab+c$", "zabbbc"));
        assert!(found("^a?b*c$", "c"));
        assert!(found("^a?b*c$", "abbc"));
        assert!(!found("^a?b*c$", "cc"));
        assert!(found("note$", "a note"));
        assert!(!found("note$", "note later"));
        assert!(found("^$", ""));
        assert!(!found("^$", "x"));
    }

    #[test]
    fn compact_ranges_preserve_unicode_and_overlap() {
        assert!(found("^[é-êa-ed-g]+$", "badgeé"));
        assert!(!found("^[é-êa-ed-g]+$", "bagz"));
        assert!(found("^[^a-z]$", "λ"));
        assert!(!found("^[^a-z]$", "x"));
    }

    #[test]
    fn budget_is_shared_between_ordinary_matches() {
        let matcher = Regex::new("cat").unwrap();
        let mut budget = 17;
        assert!(matcher.is_match("cat", &mut budget).unwrap());
        assert!(matcher.is_match("cat", &mut budget).is_err());
        assert_eq!(budget, 0);
    }
}
