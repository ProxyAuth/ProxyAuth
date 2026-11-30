//! Module de synchronisation interne pour remplacer once_cell, dashmap, arc-swap
//! 
//! Objectif: réduire les dépendances externes en utilisant std::sync + implémentations internes

pub mod lazy;
pub mod dashmap_compat;
pub mod arc_swap_compat;

pub use lazy::Lazy;
pub use dashmap_compat::DashMap;
pub use arc_swap_compat::ArcSwap;