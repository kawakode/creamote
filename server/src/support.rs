//! Sessions Quick Support en cours : exécutables sans installation d'une
//! organisation, connectés au rendezvous. Gardées en mémoire (elles
//! disparaissent avec la connexion), visibles dans la console de
//! l'organisation ; seuls ses techniciens obtiennent un ticket pour elles.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use creamote_crypto::DeviceId;

#[derive(Debug, Clone, serde::Serialize)]
pub struct SupportSession {
    /// ID court affiché (« 012 345 678 »).
    pub device_id: String,
    #[serde(skip)]
    pub signing_key: [u8; 32],
    pub entity_id: String,
    pub fleet_id: String,
    pub package_id: String,
    pub package_name: String,
    /// Nom de la machine et de l'utilisateur, annoncés par le Quick Support
    /// (non vérifiés).
    pub name: String,
    pub user: String,
    pub platform: String,
    pub since: i64,
    #[serde(skip)]
    conn_id: u64,
}

impl SupportSession {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        signing_key: [u8; 32],
        entity_id: String,
        fleet_id: String,
        package_id: String,
        package_name: String,
        name: String,
        user: String,
        platform: String,
        since: i64,
        conn_id: u64,
    ) -> Self {
        Self {
            device_id: DeviceId::from_signing_key(&signing_key).to_string(),
            signing_key,
            entity_id,
            fleet_id,
            package_id,
            package_name,
            name,
            user,
            platform,
            since,
            conn_id,
        }
    }
}

/// Registre partagé entre le rendezvous et l'API.
#[derive(Debug, Clone, Default)]
pub struct Registry(Arc<Mutex<HashMap<[u8; 32], SupportSession>>>);

impl Registry {
    pub fn insert(&self, s: SupportSession) {
        self.0.lock().expect("verrou sain").insert(s.signing_key, s);
    }

    /// Retire la session de `key` ouverte par la connexion `conn_id` (une
    /// reconnexion plus récente est gardée).
    pub fn remove(&self, key: &[u8; 32], conn_id: u64) -> Option<SupportSession> {
        let mut map = self.0.lock().expect("verrou sain");
        if map.get(key).is_some_and(|s| s.conn_id == conn_id) {
            map.remove(key)
        } else {
            None
        }
    }

    pub fn by_entity(&self, entity_id: &str) -> Vec<SupportSession> {
        let mut v: Vec<_> = self
            .0
            .lock()
            .expect("verrou sain")
            .values()
            .filter(|s| s.entity_id == entity_id)
            .cloned()
            .collect();
        v.sort_by_key(|s| s.since);
        v
    }

    /// Sessions dont l'ID court est `id`.
    pub fn find(&self, id: DeviceId) -> Vec<SupportSession> {
        self.0
            .lock()
            .expect("verrou sain")
            .values()
            .filter(|s| DeviceId::from_signing_key(&s.signing_key) == id)
            .cloned()
            .collect()
    }

    /// Ferme (dans la console) toutes les sessions d'un package révoqué : les
    /// tickets ne sont plus émis pour elles.
    pub fn remove_package(&self, package_id: &str) {
        self.0
            .lock()
            .expect("verrou sain")
            .retain(|_, s| s.package_id != package_id);
    }
}
