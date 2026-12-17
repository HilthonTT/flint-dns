//! A bounded map that evicts the least recently used entry, with O(1)
//! lookups, inserts and evictions.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;

const NIL: usize = usize::MAX;

struct Node<K, V> {
    key: K,
    value: V,
    /// Towards the most recently used end.
    prev: usize,
    /// Towards the least recently used end.
    next: usize,
}

/// Entries live in a slab and form a doubly linked list in order of use.
pub(crate) struct Lru<K, V> {
    map: HashMap<K, usize>,
    slab: Vec<Option<Node<K, V>>>,
    free: Vec<usize>,
    /// Most recently used.
    head: usize,
    /// Least recently used.
    tail: usize,
    capacity: usize,
}

impl<K: Hash + Eq + Clone, V> Lru<K, V> {
    pub(crate) fn new(capacity: usize) -> Lru<K, V> {
        Lru {
            map: HashMap::new(),
            slab: Vec::new(),
            free: Vec::new(),
            head: NIL,
            tail: NIL,
            capacity: capacity.max(1),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    pub(crate) fn clear(&mut self) {
        self.map.clear();
        self.slab.clear();
        self.free.clear();
        self.head = NIL;
        self.tail = NIL;
    }

    fn node(&self, idx: usize) -> &Node<K, V> {
        self.slab[idx].as_ref().expect("linked slot is occupied")
    }

    fn node_mut(&mut self, idx: usize) -> &mut Node<K, V> {
        self.slab[idx].as_mut().expect("linked slot is occupied")
    }

    fn unlink(&mut self, idx: usize) {
        let (prev, next) = {
            let n = self.node(idx);
            (n.prev, n.next)
        };
        if prev == NIL {
            self.head = next;
        } else {
            self.node_mut(prev).next = next;
        }
        if next == NIL {
            self.tail = prev;
        } else {
            self.node_mut(next).prev = prev;
        }
    }

    fn push_front(&mut self, idx: usize) {
        let head = self.head;
        {
            let n = self.node_mut(idx);
            n.prev = NIL;
            n.next = head;
        }
        if head == NIL {
            self.tail = idx;
        } else {
            self.node_mut(head).prev = idx;
        }
        self.head = idx;
    }

    fn touch(&mut self, idx: usize) {
        if self.head != idx {
            self.unlink(idx);
            self.push_front(idx);
        }
    }

    /// Looks up an entry without changing its position.
    #[cfg(test)]
    pub(crate) fn peek<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = *self.map.get(key)?;
        Some(&self.node(idx).value)
    }

    /// Looks up an entry and marks it as the most recently used.
    pub(crate) fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = *self.map.get(key)?;
        self.touch(idx);
        Some(&mut self.node_mut(idx).value)
    }

    /// Inserts or replaces an entry as the most recently used one. Returns
    /// the entry evicted to make room, if any.
    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<(K, V)> {
        if let Some(&idx) = self.map.get(&key) {
            self.node_mut(idx).value = value;
            self.touch(idx);
            return None;
        }
        let evicted = if self.map.len() >= self.capacity {
            self.pop_lru()
        } else {
            None
        };
        let node = Node {
            key: key.clone(),
            value,
            prev: NIL,
            next: NIL,
        };
        let idx = match self.free.pop() {
            Some(idx) => {
                self.slab[idx] = Some(node);
                idx
            }
            None => {
                self.slab.push(Some(node));
                self.slab.len() - 1
            }
        };
        self.map.insert(key, idx);
        self.push_front(idx);
        evicted
    }

    pub(crate) fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.map.remove(key)?;
        Some(self.take(idx).1)
    }

    /// Removes and returns the least recently used entry.
    pub(crate) fn pop_lru(&mut self) -> Option<(K, V)> {
        if self.tail == NIL {
            return None;
        }
        let idx = self.tail;
        let (key, value) = self.take(idx);
        self.map.remove(&key);
        Some((key, value))
    }

    fn take(&mut self, idx: usize) -> (K, V) {
        self.unlink(idx);
        let node = self.slab[idx].take().expect("linked slot is occupied");
        self.free.push(idx);
        (node.key, node.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_the_least_recently_used() {
        let mut lru = Lru::new(3);
        for i in 0..3 {
            assert!(lru.insert(i, i * 10).is_none());
        }
        // Using 0 makes 1 the oldest.
        assert_eq!(lru.get_mut(&0).copied(), Some(0));
        assert_eq!(lru.insert(3, 30), Some((1, 10)));
        assert_eq!(lru.len(), 3);
        assert!(lru.peek(&1).is_none());
        // peek does not refresh: 2 is now the oldest.
        assert_eq!(lru.peek(&2), Some(&20));
        assert_eq!(lru.insert(4, 40), Some((2, 20)));
    }

    #[test]
    fn replace_remove_and_reuse_slots() {
        let mut lru = Lru::new(2);
        lru.insert("a", 1);
        lru.insert("b", 2);
        assert!(lru.insert("a", 3).is_none(), "replacing does not evict");
        assert_eq!(lru.peek("a"), Some(&3));
        assert_eq!(lru.remove("a"), Some(3));
        assert_eq!(lru.remove("a"), None);
        lru.insert("c", 4);
        assert_eq!(lru.len(), 2);
        assert_eq!(lru.slab.len(), 2, "the freed slot was reused");
        assert_eq!(lru.pop_lru(), Some(("b", 2)));
        assert_eq!(lru.pop_lru(), Some(("c", 4)));
        assert_eq!(lru.pop_lru(), None);
        lru.insert("d", 5);
        lru.clear();
        assert_eq!(lru.len(), 0);
        assert!(lru.peek("d").is_none());
    }

    #[test]
    fn stays_consistent_under_churn() {
        let mut lru = Lru::new(50);
        for i in 0u32..10_000 {
            let k = i.wrapping_mul(2_654_435_761) % 200;
            if i % 7 == 0 {
                lru.remove(&k);
            } else if i % 3 == 0 {
                lru.get_mut(&k);
            } else {
                lru.insert(k, i);
            }
            assert!(lru.len() <= 50);
        }
        // Walk the list both ways: it must hold exactly the mapped entries.
        let mut forward = 0;
        let mut idx = lru.head;
        while idx != NIL {
            forward += 1;
            idx = lru.node(idx).next;
        }
        let mut backward = 0;
        let mut idx = lru.tail;
        while idx != NIL {
            backward += 1;
            idx = lru.node(idx).prev;
        }
        assert_eq!((forward, backward), (lru.len(), lru.len()));
    }
}
