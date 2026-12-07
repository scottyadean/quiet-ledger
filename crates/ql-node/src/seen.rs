//! Bounded set of recently seen ids, so gossip does not re-fetch or re-forward
//! the same transfer. Oldest ids are forgotten first.

use std::collections::{HashSet, VecDeque};

pub type Id = [u8; 64];

#[derive(Debug)]
pub struct SeenSet {
    cap: usize,
    set: HashSet<Id>,
    order: VecDeque<Id>,
}

impl SeenSet {
    pub fn new(cap: usize) -> Self {
        SeenSet { cap: cap.max(1), set: HashSet::new(), order: VecDeque::new() }
    }

    pub fn contains(&self, id: &Id) -> bool {
        self.set.contains(id)
    }

    /// Insert `id`. Returns false if it was already present.
    pub fn insert(&mut self, id: Id) -> bool {
        if !self.set.insert(id) {
            return false;
        }
        self.order.push_back(id);
        if self.order.len() > self.cap
            && let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        true
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(b: u8) -> Id {
        [b; 64]
    }

    #[test]
    fn insert_and_evict_oldest() {
        let mut s = SeenSet::new(2);
        assert!(s.insert(id(1)));
        assert!(!s.insert(id(1)));
        s.insert(id(2));
        s.insert(id(3));
        assert_eq!(s.len(), 2);
        assert!(!s.contains(&id(1)));
        assert!(s.contains(&id(2)) && s.contains(&id(3)));
    }
}
