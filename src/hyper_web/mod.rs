//! ProxyAuth web layer, built directly on hyper 1.x.
//!
//! Replaces actix-web by replicating exactly the portion of its API
//! that ProxyAuth uses (`HttpRequest`, `HttpResponse`, `web::Data`,
//! `App`, middlewares, `HttpServer`…), so that business code only
//! changes its `use` statements. See each sub-module for the actix
//! behavior choices that were carried over.

pub mod app;
pub mod body;
pub mod error;
pub mod extract;
pub mod request;
pub mod response;
pub mod server;
pub mod test;

pub use app::App;
pub use error::{Error, ResponseError};
pub use extract::FromRequest;
pub use request::{ConnectionInfo, HttpMessage, HttpRequest};
pub use response::{HttpResponse, HttpResponseBuilder, Responder};
pub use server::HttpServer;

pub use ::cookie;

/// HTTP types (crate `http` 1.x, the one hyper uses).
pub mod http {
    pub use ::http::{Extensions, HeaderMap, Method, StatusCode, Uri, Version};
    pub mod header {
        pub use super::super::response::{
            ContentType, TryIntoHeaderName, TryIntoHeaderPair, TryIntoHeaderValue,
        };
        pub use ::http::header::*;
    }
}

/// Equivalent of `actix_web::web`.
pub mod web {
    pub use super::app::{
        Resource, Route, delete, get, head, method, patch, post, put, resource, to,
    };
    pub use super::extract::{Data, Form, Json, Payload, PayloadConfig, Query};
    pub use bytes::Bytes;
    pub use bytes::BytesMut;
}

/// "Internal" types used by middlewares.
pub mod dev {
    pub use super::app::{
        AppService, Middleware, Next, ServiceFuture, ServiceRequest, ServiceResponse,
    };
    pub use super::body::BodySize;
    pub use super::extract::Payload;
    pub use super::server::Server;
    pub use super::server::ServerHandle;
}

pub mod rt {
    pub use tokio::time;
}
