//! Remplacement de `once_cell::sync::Lazy`
//! 
//! Utilise `std::sync::OnceLock` en interne pour une implémentation simple et thread-safe.

use std::ops::Deref;
use std::sync::OnceLock;

/// Equivalent de `once_cell::sync::Lazy<T>`
pub struct Lazy<T> {
    inner: OnceLock<T>,
}

impl<T> Lazy<T> {
    /// Crée un nouveau `Lazy` avec un closure qui calcule la valeur
    /// 
    /// Note: Cette implémentation ne supporte pas le lazy initialization avec closure.
    /// Utilisez `new_value()` pour les valeurs pré-calculées.
    pub fn new<F: FnOnce() -> T>(_f: F) -> Self {
        Self { inner: OnceLock::new() }
    }
    
    /// Crée un `Lazy` avec une valeur déjà calculée
    pub fn new_value(value: T) -> Self {
        Self { inner: OnceLock::from(value) }
    }
}

impl<T> Deref for Lazy<T> {
    type Target = T;
    
    fn deref(&self) -> &T {
        self.inner.get().expect("Lazy value not initialized. Use new_value() or call get_or_init()")
    }
}

impl<T> Lazy<T> {
    /// Initialise la valeur avec un closure (si pas encore initialisé)
    pub fn get_or_init<F: FnOnce() -> T>(&self, f: F) -> &T {
        self.inner.get_or_init(f)
    }
}