# 📊 Analyse des dépendances ProxyAuth

## Chiffres clés

- **Dépendances directes**: 86
- **Total paquets** (transitifs inclus): 473
- **Objectif réaliste**: 35-40 libs (réduction de **53-59%**)

## 🎯 Répartition par criticité

### 🟢 ESSENTIELLES (17 libs) - À GARDER

Ces libs sont au cœur du système et seraient très coûteuses à recoder :

| Catégorie | Libs | Justification |
|-----------|------|---------------|
| **Async/HTTP** | tokio, hyper, http, http-body, futures-util | Runtime et HTTP fondamentaux |
| **TLS** | rustls, tokio-rustls, ring, webpki-roots | Sécurité TLS |
| **Serialization** | serde, serde_json, serde_yaml | Config et API |
| **CLI/Logging** | clap, tracing, tracing-subscriber | Interface et logs |
| **DB/SMTP** | diesel, lettre | Multi-DB et email |

**Total**: 17 libs fondamentales

### 🟡 OPTIMISABLES (20 libs) - À RÉDUIRE

| Libs | Remplacement | Gain |
|------|--------------|------|
| reqwest | hyper client direct | -1 |
| hyper-util | code interne | -1 |
| hyper-rustls | tokio-rustls | -1 |
| tower-service | std::future | -1 |
| flate2 | zstd ou std | -1 |
| brotli | supprimer si optionnel | -1 |
| dashmap | std::sync::RwLock | -1 |
| once_cell | std::sync::OnceLock | -1 |
| arc-swap | std::sync::Arc | -1 |
| lru | HashMap + eviction | -1 |
| quick_cache | supprimer (redundant) | -1 |
| bytes | std::vec | -1 |
| memchr | std::str | -1 |
| itoa | std::string | -1 |
| rustc-hash | std::hash | -1 |
| ahash | supprimer (redundant) | -1 |
| mime | code interne | -1 |
| cookie | code interne | -1 |
| notify | std::fs (polling) | -1 |
| quanta | std::time | -1 |

**Total**: 20 libs à optimiser

### 🔴 FACILEMENT REMPLAÇABLES (25 libs) - À CODER

| Libs | Lignes code | Effort |
|------|-------------|--------|
| base64 | ~50 | 2h |
| base32 | ~50 | 2h |
| hex | ~30 | 1h |
| data-encoding | ~100 | 4h |
| urlencoding | ~50 | 2h |
| sha2 | utiliser ring | 0h |
| hmac | utiliser ring | 0h |
| hkdf | utiliser ring | 0h |
| subtle | utiliser ring | 0h |
| chacha20poly1305 | utiliser ring | 0h |
| argon2 | utiliser ring (PBKDF2) | 0h |
| blake3 | utiliser ring (SHA3) | 0h |
| rand | std::random | 0h |
| getrandom | std::random | 0h |
| rand_core | std::random | 0h |
| chrono | std::time | 0h |
| chrono-tz | std::time | 0h |
| time | std::time | 0h |
| jsonwebtoken | code interne | 4h |
| totp-rs | code interne | 2h |
| zerocrypt | code interne | 4h |
| rpassword | std::io | 0h |
| regex | matching simple | 4h |
| ipnet | code interne | 2h |
| pem | code interne | 1h |

**Total**: 25 libs remplaçables (~30h de dev)

### 🟣 OPTIONNELLES (15 libs) - À SUPPRIMER SI NON UTILISÉES

| Feature | Libs | Action |
|---------|------|--------|
| ACME/Let's Encrypt | instant-acme, rcgen, x509-parser, pem | Garder si utilisé |
| Anti-bot avancé | quanta, notify | Garder si utilisé |
| Storage alternatif | lmdb-rkv, redis | Garder si utilisé |
| OpenPGP | sequoia-openpgp | Supprimer si non utilisé |
| System calls | nix, socket2 | Remplacer par libc |
| Allocators | mimalloc, libmimalloc-sys, tikv-jemallocator, tikv-jemalloc-ctl | Garder 1, supprimer les autres |
| Testing | serial_test | Dev uniquement |

**Total**: 15 libs optionnelles

## 📈 Estimation de réduction par phase

### Phase 1: Réduction immédiate (1 semaine)

**Actions**:
1. Supprimer les redondances:
   - `ahash` ET `rustc-hash` → garder `std::hash`
   - `chrono` ET `time` → garder `std::time`
   - `lru` ET `quick_cache` → garder 1 ou coder

2. Remplacer la crypto simple par `ring`:
   - `sha2` → `ring::digest`
   - `hmac` → `ring::hmac`
   - `hkdf` → `ring::hkdf`
   - `subtle` → `ring::constant_time`
   - `chacha20poly1305` → `ring::aead`
   - `argon2` → `ring::pbkdf2` (ou garder si nécessaire)

3. Coder les encoders simples (~200 lignes):
   - `base64` (encode/decode)
   - `base32` (encode/decode)
   - `hex` (encode/decode)
   - `urlencoding` (encode/decode)

**Gain**: ~15-20 libs supprimées  
**Effort**: 1 semaine  
**Risque**: Faible

### Phase 2: Optimisation moyenne (2-3 semaines)

**Actions**:
4. Simplifier les data structures:
   - `dashmap` → `std::sync::RwLock<HashMap>`
   - `once_cell` → `std::sync::OnceLock`
   - `arc-swap` → `std::sync::Arc<AtomicPtr>`

5. Réduire les HTTP clients:
   - Utiliser `hyper` directement au lieu de `reqwest`
   - Supprimer `tower-service`, `hyper-util` si possible

6. Coder les features d'auth:
   - `jsonwebtoken` → code interne (~200 lignes)
   - `totp-rs` → code interne (~100 lignes)
   - `zerocrypt` → code interne (~200 lignes)
   - `ipnet` → code interne (~100 lignes)

**Gain**: ~15-20 libs supplémentaires  
**Effort**: 2-3 semaines  
**Risque**: Moyen

### Phase 3: Refactoring avancé (1-2 semaines)

**Actions**:
7. Supprimer les features optionnelles non-utilisées:
   - `sequoia-openpgp` (si non utilisé)
   - `lmdb-rkv` (si non utilisé)
   - `redis` (si non utilisé)

8. Refactoring avancé:
   - `regex` → matching simple si possible
   - `notify` → polling std::fs
   - `nix` → libc direct

**Gain**: ~10-15 libs supplémentaires  
**Effort**: 1-2 semaines  
**Risque**: Élevé

## ✅ Bénéfices de la réduction

1. **Sécurité**: 
   - 50% moins de surface d'attaque
   - Moins de CVEs potentielles
   - Supply chain plus courte

2. **Performance**:
   - Build 30-40% plus rapide
   - Binary 20-30% plus petit
   - Moins de code à charger

3. **Maintenance**:
   - Moins de libs à mettre à jour
   - Moins de bugs potentiels
   - Code plus lisible

4. **Transparence**:
   - Logique métier visible
   - Moins de "boîte noire"
   - Debugging plus facile

## ⚠️ Risques et mitigations

| Risque | Probabilité | Mitigation |
|--------|-------------|------------|
| Bugs dans le code interne | Moyenne | 786 tests existants + tests nouveaux |
| Temps de développement | Élevée | 2-4 semaines estimées |
| Perte de features | Faible | Garder les libs essentielles |
| Maintenance future | Moyenne | Documenter bien le code interne |

## 🎯 Recommandation finale

**Commencer par la Phase 1** (gain rapide, risque faible):
- Gain: 15-20 libs
- Effort: 1 semaine
- Résultat: 86 → ~66 libs

**Puis Phase 2** si le temps le permet:
- Gain: 15-20 libs
- Effort: 2-3 semaines
- Résultat: ~66 → ~46 libs

**Phase 3** uniquement si nécessaire:
- Gain: 10-15 libs
- Effort: 1-2 semaines
- Résultat: ~46 → ~35-40 libs

## 📋 Checklist de mise en œuvre

### Phase 1 (Semaine 1)
- [ ] Supprimer `ahash` et `rustc-hash`, utiliser `std::hash`
- [ ] Supprimer `chrono` et `time`, utiliser `std::time`
- [ ] Supprimer `quick_cache` (redundant avec `lru`)
- [ ] Remplacer `sha2`, `hmac`, `hkdf`, `subtle`, `chacha20poly1305` par `ring`
- [ ] Coder `base64`, `base32`, `hex`, `urlencoding` (~200 lignes)
- [ ] Tests + build + validation

### Phase 2 (Semaines 2-4)
- [ ] Remplacer `dashmap` par `std::sync::RwLock<HashMap>`
- [ ] Remplacer `once_cell` par `std::sync::OnceLock`
- [ ] Remplacer `arc-swap` par `std::sync::Arc`
- [ ] Supprimer `reqwest`, utiliser `hyper` client
- [ ] Coder `jsonwebtoken`, `totp-rs`, `zerocrypt`, `ipnet` (~600 lignes)
- [ ] Tests + build + validation

### Phase 3 (Semaines 4-6)
- [ ] Supprimer `sequoia-openpgp` si non utilisé
- [ ] Supprimer `lmdb-rkv`, `redis` si non utilisés
- [ ] Remplacer `regex` par matching simple
- [ ] Tests + build + validation

## 📊 Résumé final

| Métrique | Actuel | Après Phase 1 | Après Phase 2 | Après Phase 3 |
|----------|--------|---------------|---------------|---------------|
| **Libs directes** | 86 | ~66 | ~46 | ~35-40 |
| **Total paquets** | 473 | ~350 | ~250 | ~180-200 |
| **Risque** | Bas | Bas | Moyen | Moyen-Élevé |
| **Effort** | - | 1 semaine | 2-3 semaines | 1-2 semaines |

**Conclusion**: Il est possible de réduire les dépendances de **53-59%** en gardant toutes les fonctionnalités essentielles, avec un effort de développement de **2-4 semaines** et un risque **faible à moyen** (avec les 786 tests existants).
