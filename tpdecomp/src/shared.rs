//! A value that its clones share until one of them changes it.

use std::collections::HashMap;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use indexmap::IndexMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Shared<T>(Arc<T>);

impl<T> Shared<T> {
    pub fn new(value: T) -> Self {
        Self(Arc::new(value))
    }

    /// Whether both are the same value in memory, so nobody changed either.
    pub(crate) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl<T> Deref for Shared<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Clone> DerefMut for Shared<T> {
    fn deref_mut(&mut self) -> &mut T {
        Arc::make_mut(&mut self.0)
    }
}

impl<A, T: FromIterator<A>> FromIterator<A> for Shared<T> {
    fn from_iter<I: IntoIterator<Item = A>>(items: I) -> Self {
        Self::new(T::from_iter(items))
    }
}

impl<'a, T> IntoIterator for &'a Shared<T> where &'a T: IntoIterator {
    type Item = <&'a T as IntoIterator>::Item;
    type IntoIter = <&'a T as IntoIterator>::IntoIter;

    fn into_iter(self) -> Self::IntoIter {
        (&*self.0).into_iter()
    }
}

impl<K, V> From<IndexMap<K, V>> for Shared<IndexMap<K, V>> {
    fn from(map: IndexMap<K, V>) -> Self {
        Self::new(map)
    }
}

impl<K, V> From<HashMap<K, V>> for Shared<HashMap<K, V>> {
    fn from(map: HashMap<K, V>) -> Self {
        Self::new(map)
    }
}

impl<A, T: From<[A; N]>, const N: usize> From<[A; N]> for Shared<T> {
    fn from(items: [A; N]) -> Self {
        Self::new(items.into())
    }
}

#[cfg(all(test, not(feature = "python")))]
#[test]
fn a_change_does_not_reach_the_other_clones() {
    let first: Shared<IndexMap<i32, i32>> = [(1, 2)].into();
    let mut second = first.clone();
    assert!(first.same(&second));
    second.insert(3, 4);
    assert!(!first.same(&second));
    assert_eq!((first.len(), second.len()), (1, 2));
}
