//! Test helpers for route management.

/// Réinitialise le cache `ORDERED_ROUTE_IDX` — à appeler avant chaque
/// test qui change les routes, pour éviter qu'un test ne pollue la
/// visibilité des suivants (les tests s'exécutent en parallèle dans le
/// même processus et partagent ce `static`).
pub fn reset_routes_order() {
    proxyauth::network::proxy::routes::reset_routes_order_impl();
}
