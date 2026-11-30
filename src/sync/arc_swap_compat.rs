//! Remplacement de `arc_swap::ArcSwap` avec `RwLock<Arc<T>>`
//! 
//! Fournit une API compatible pour le remplacement atomique de `Arc<T>`.

use std::sync::{Arc, RwLock};

/// Equivalent de `arc_swap::ArcSwap<T>`
pub struct ArcSwap<T> {
    inner: RwLock<Arc<T>>,
}

impl<T> ArcSwap<T> {
    /// Crée un nouveau `ArcSwap` avec une valeur initiale
    pub fn new(value: T) -> Self {
        Self {
            inner: RwLock::new(Arc::new(value)),
        }
    }
    
    /// Crée un `ArcSwap` depuis un `Arc` existant
    pub fn from_arc(arc: Arc<T>) -> Self {
        Self {
            inner: RwLock::new(arc),
        }
    }
    
    /// Récupère le `Arc<T>` actuel
    pub fn load(&self) -> Arc<T> {
        self.inner.read().unwrap().clone()
    }
    
    /// Remplace la valeur
    pub fn store(&self, new_value: Arc<T>) {
        *self.inner.write().unwrap() = new_value;
    }
    
    /// Compare et remplace si la valeur actuelle est égale à old_value
    pub fn compare_and_swap(&self, old_value: &Arc<T>, new_value: Arc<T>) -> bool {
        let mut write = self.inner.write().unwrap();
        if Arc::ptr_eq(&*write, old_value) {
            *write = new_value;
            true
        } else {
            false
        }
    }
    
    /// Applique une fonction pour calculer la nouvelle valeur
    pub fn rc_swap(&self, f: impl FnOnce(&Arc<T>) -> Arc<T>) {
        let mut write = self.inner.write().unwrap();
        let new_value = f(&*write);
        *write = new_value;
    }
}

impl<T> Default for ArcSwap<T>
where
    T: Default,
{
    fn default() -> Self {
        Self {
            inner: RwLock::new(Arc::new(T::default())),
        }
    }
}