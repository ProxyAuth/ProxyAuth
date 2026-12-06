// Copyright 2025 Vladimir Souchet
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

pub mod acme;
pub mod compression;
// Module inception is intentional: `config::config` holds the runtime
// config types (AppConfig, RouteRule) while `config::def_config` holds
// the defaults; renaming would break dozens of import paths.
#[allow(clippy::module_inception)]
pub mod config;
pub mod def_config;
pub mod internal_cache;
pub mod logging;
pub mod sorted;
pub mod unknown_keys;
