//! Remplacement de `dashmap::DashMap` avec `std::sync::RwLock<HashMap>`
//! 
//! Fournit une API compatible avec `dashmap::DashMap` mais sans sharding interne.
//! Note: cette implémentation est plus simple et ne fait pas de sharding.

use std::collections::HashMap;
use std::sync::RwLock;

/// Equivalent de `dashmap::DashMap<K, V>`
pub struct DashMap<K, V> {
    inner: RwLock<HashMap<K, V>>,
}

impl<K: std::hash::Hash + Eq + Clone, V> DashMap<K, V> {
    /// Crée un nouveau `DashMap` vide
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
        }
    }
    
    /// Crée un `DashMap` avec une capacité initiale
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: RwLock::new(HashMap::with_capacity(capacity)),
        }
    }
    
    /// Insère une clé-valeur
    pub fn insert(&self, key: K, value: V) -> Option<V> {
        self.inner.write().unwrap().insert(key, value)
    }
    
    /// Récupère une valeur (cloned)
    pub fn get(&self, key: &K) -> Option<V>
    where
        V: Clone,
    {
        self.inner.read().unwrap().get(key).cloned()
    }
    
    /// Récupère une valeur par référence
    pub fn get_ref(&self, _key: &K) -> Option<std::sync::RwLockReadGuard<'_, HashMap<K, V>>> {
        self.inner.read().ok()
    }
    
    /// Supprime une clé
    pub fn remove(&self, key: &K) -> Option<V> {
        self.inner.write().unwrap().remove(key)
    }
    
    /// Retourne le nombre d'éléments
    pub fn len(&self) -> usize {
        self.inner.read().unwrap().len()
    }
    
    /// Vérifie si vide
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    
    /// Itère sur les paires clé-valeur (retourne un Vec)
    pub fn iter_cloned(&self) -> Vec<(K, V)>
    where
        V: Clone,
    {
        self.inner.read().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }
    
    /// Applique une fonction à la valeur si elle existe
    pub fn get_mut(&self, _key: &K) -> Option<std::sync::RwLockWriteGuard<'_, HashMap<K, V>>> {
        self.inner.write().ok()
    }
    
    /// Retourne true si la clé existe
    pub fn contains_key(&self, key: &K) -> bool {
        self.inner.read().unwrap().contains_key(key)
    }
    
    /// Élargit la map
    pub fn clear(&self) {
        self.inner.write().unwrap().clear()
    }
    
    /// Retourne la valeur ou insère une valeur par défaut
    pub fn entry_or_insert(&self, key: K, default: V) -> V
    where
        V: Clone,
    {
        let mut write = self.inner.write().unwrap();
        write.entry(key).or_insert_with(|| default).clone()
    }
}

impl<K: std::hash::Hash + Eq, V> Default for DashMap<K, V> {
    fn default() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
        }
    }
}