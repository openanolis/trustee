// Copyright (c) 2023 by Rivos Inc.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

use actix_web::{
    http::{header::Header, Method},
    middleware, web, App, HttpRequest, HttpResponse, HttpServer,
};
use actix_web_httpauth::headers::authorization::{Authorization, Bearer};
use anyhow::Context;
use log::info;

use crate::{
    admin::Admin, config::KbsConfig, jwe::jwe, plugins::PluginManager, policy_engine::PolicyEngine,
    token::TokenVerifier, Error, Result,
};

const KBS_PREFIX: &str = "/kbs/v0";

macro_rules! kbs_path {
    ($path:expr) => {
        format!("{}/{}", KBS_PREFIX, $path)
    };
}

// Reject previously issued sample tokens too, including tokens restored from
// a shared session store. Check the verifier's evidence namespace, never
// user-supplied runtime data.
fn contains_sample_evidence(claims: &serde_json::Value) -> bool {
    if let Some(submods) = claims.get("submods").and_then(|v| v.as_object()) {
        for submod in submods.values() {
            if let Some(evidence) = submod.get("ear.veraison.annotated-evidence") {
                if evidence.get("sample").is_some() || evidence.get("sampledevice").is_some() {
                    return true;
                }
            }
        }
    }
    if let Some(tcb) = claims.get("tcb-status").and_then(|v| v.as_object()) {
        return tcb
            .keys()
            .any(|key| key.starts_with("sample.") || key.starts_with("sampledevice."));
    }
    false
}

#[test]
fn sample_evidence_in_signed_claims() {
    use serde_json::json;
    assert!(contains_sample_evidence(&json!({
        "submods": {"cpu0": {"ear.veraison.annotated-evidence": {"sample": {}}}}
    })));
    assert!(contains_sample_evidence(&json!({
        "submods": {"gpu1": {"ear.veraison.annotated-evidence": {"sampledevice": {}}}}
    })));
    assert!(contains_sample_evidence(
        &json!({"tcb-status": {"sample.svn": 1}})
    ));
    assert!(!contains_sample_evidence(&json!({
        "submods": {"cpu0": {"ear.veraison.annotated-evidence": {
            "tdx": {}, "runtime_data_claims": {"sample": true}
        }}}
    })));
}

/// The KBS API server
#[derive(Clone)]
pub struct ApiServer {
    plugin_manager: PluginManager,

    #[cfg(feature = "as")]
    attestation_service: crate::attestation::AttestationService,

    policy_engine: PolicyEngine,
    admin_auth: Admin,
    config: KbsConfig,
    token_verifier: TokenVerifier,
}

impl ApiServer {
    async fn get_attestation_token(&self, request: &HttpRequest) -> anyhow::Result<String> {
        #[cfg(feature = "as")]
        if let Ok(token) = self
            .attestation_service
            .get_attest_token_from_session(request)
            .await
        {
            return Ok(token);
        }

        // A key supplied by a client is not a trust anchor. Only the token
        // from our own attested session may use an unpinned AS key.
        if self.config.attestation_token.insecure_key {
            anyhow::bail!("external attestation tokens require a trusted signing key");
        }

        let bearer = Authorization::<Bearer>::parse(request)
            .context("parse Authorization header failed")?
            .into_scheme();

        let token = bearer.token().to_string();

        Ok(token)
    }

    pub async fn new(config: KbsConfig) -> Result<Self> {
        let plugin_manager = PluginManager::try_from(config.plugins.clone())
            .map_err(|e| Error::PluginManagerInitialization { source: e })?;
        let token_verifier = TokenVerifier::from_config(config.attestation_token.clone()).await?;
        let policy_engine = PolicyEngine::new(&config.policy_engine).await?;
        let admin_auth = Admin::try_from(config.admin.clone())?;

        #[cfg(feature = "as")]
        let attestation_service =
            crate::attestation::AttestationService::new(config.attestation_service.clone()).await?;

        Ok(Self {
            config,
            plugin_manager,
            policy_engine,
            admin_auth,
            token_verifier,

            #[cfg(feature = "as")]
            attestation_service,
        })
    }

    /// Start the HTTP server and serve API requests.
    pub async fn serve(self) -> Result<()> {
        actix::spawn(self.server()?)
            .await
            .map_err(|e| Error::HTTPFailed { source: e.into() })?
            .map_err(|e| Error::HTTPFailed { source: e.into() })
    }

    /// Setup API server
    pub fn server(self) -> Result<actix_web::dev::Server> {
        info!(
            "Starting HTTP{} server at {:?}",
            if !self.config.http_server.insecure_http {
                "S"
            } else {
                ""
            },
            self.config.http_server.sockets
        );

        let http_config = self.config.http_server.clone();
        let http_server = HttpServer::new({
            move || {
                let api_server = self.clone();
                App::new()
                    .wrap(middleware::Logger::default())
                    .app_data(web::Data::new(api_server))
                    .app_data(web::PayloadConfig::new(
                        (1024 * 1024 * http_config.payload_request_size) as usize,
                    ))
                    .service(
                        web::resource([kbs_path!("{base_path}{additional_path:.*}")])
                            .route(web::get().to(api))
                            .route(web::post().to(api))
                            .route(web::delete().to(api)),
                    )
            }
        });

        if !http_config.insecure_http {
            let tls_server = http_server
                .bind_openssl(
                    &http_config.sockets[..],
                    crate::http::tls_config(&http_config)
                        .map_err(|e| Error::HTTPSFailed { source: e })?,
                )
                .map_err(|e| Error::HTTPSFailed { source: e.into() })?;

            return Ok(tls_server.run());
        }

        Ok(http_server
            .bind(&http_config.sockets[..])
            .map_err(|e| Error::HTTPFailed { source: e.into() })?
            .run())
    }
}

/// APIs
pub(crate) async fn api(
    request: HttpRequest,
    body: web::Bytes,
    core: web::Data<ApiServer>,
) -> Result<HttpResponse> {
    let query = request.query_string();
    let base_path = request
        .match_info()
        .get("base_path")
        .ok_or(Error::InvalidRequestPath {
            path: request.path().to_string(),
        })?;
    let additional_path =
        request
            .match_info()
            .get("additional_path")
            .ok_or(Error::InvalidRequestPath {
                path: request.path().to_string(),
            })?;

    let endpoint = format!("{base_path}{additional_path}");

    match base_path {
        #[cfg(feature = "as")]
        "auth" if request.method() == Method::POST => core
            .attestation_service
            .auth(&body)
            .await
            .map_err(From::from),
        #[cfg(feature = "as")]
        "attest" if request.method() == Method::POST => core
            .attestation_service
            .attest(&body, request)
            .await
            .map_err(From::from),
        #[cfg(feature = "as")]
        "attestation-policy" if request.method() == Method::POST => {
            core.admin_auth.validate_auth(&request)?;
            core.attestation_service.set_policy(&body).await?;

            Ok(HttpResponse::Ok().finish())
        }
        #[cfg(feature = "as")]
        "attestation-policy" if request.method() == Method::GET && !additional_path.is_empty() => {
            core.admin_auth.validate_auth(&request)?;
            let policy_id = additional_path.strip_prefix('/').unwrap_or(additional_path);

            let policy = core.attestation_service.get_policy(policy_id).await?;
            Ok(HttpResponse::Ok()
                .content_type("application/json")
                .body(policy))
        }
        #[cfg(feature = "as")]
        "attestation-policy"
            if request.method() == Method::DELETE && !additional_path.is_empty() =>
        {
            core.admin_auth.validate_auth(&request)?;
            let policy_id = additional_path.strip_prefix('/').unwrap_or(additional_path);

            core.attestation_service.delete_policy(policy_id).await?;
            Ok(HttpResponse::Ok().finish())
        }
        #[cfg(feature = "as")]
        "attestation-policies" if request.method() == Method::GET => {
            core.admin_auth.validate_auth(&request)?;
            let policies = core.attestation_service.list_policies().await?;
            let policies_json = serde_json::to_string(&policies)?;

            Ok(HttpResponse::Ok()
                .content_type("application/json")
                .body(policies_json))
        }
        // TODO: consider to rename the api name for it is not only for
        // resource retrievement but for all plugins.
        "resource-policy" if request.method() == Method::POST => {
            core.admin_auth.validate_auth(&request)?;
            core.policy_engine.set_policy(&body).await?;

            Ok(HttpResponse::Ok().finish())
        }
        // TODO: consider to rename the api name for it is not only for
        // resource retrievement but for all plugins.
        "resource-policy" if request.method() == Method::GET => {
            core.admin_auth.validate_auth(&request)?;
            let policy = core.policy_engine.get_policy().await?;

            Ok(HttpResponse::Ok().content_type("text/xml").body(policy))
        }
        "resources" if request.method() == Method::GET => {
            core.admin_auth.validate_auth(&request)?;
            // Get the resource plugin
            let plugin = core
                .plugin_manager
                .get("resource")
                .ok_or(Error::PluginNotFound {
                    plugin_name: "resource".to_string(),
                })?;

            let body = body.to_vec();
            let response = plugin
                .handle(&body, query, "/resources", request.method())
                .await
                .map_err(|e| Error::PluginInternalError { source: e })?;

            Ok(HttpResponse::Ok()
                .content_type("application/json")
                .body(response))
        }
        // If the base_path cannot be served by any of the above built-in
        // functions, try fulfilling the request via the PluginManager.
        plugin_name => {
            let plugin = core
                .plugin_manager
                .get(plugin_name)
                .ok_or(Error::PluginNotFound {
                    plugin_name: plugin_name.to_string(),
                })?;

            let body = body.to_vec();
            if plugin
                .validate_auth(&body, query, additional_path, request.method())
                .await
                .map_err(|e| Error::PluginInternalError { source: e })?
            {
                // Plugin calls need to be authorized by the admin auth
                core.admin_auth.validate_auth(&request)?;
                let response = plugin
                    .handle(&body, query, additional_path, request.method())
                    .await
                    .map_err(|e| Error::PluginInternalError { source: e })?;

                Ok(HttpResponse::Ok().content_type("text/xml").body(response))
            } else {
                // Plugin calls need to be authorized by the Token and policy
                let token = core
                    .get_attestation_token(&request)
                    .await
                    .map_err(|_| Error::TokenNotFound)?;

                let claims = core.token_verifier.verify(token).await?;

                #[cfg(feature = "as")]
                let allow_sample = core.attestation_service.allows_sample_attestation();
                #[cfg(not(feature = "as"))]
                let allow_sample = false;
                if !allow_sample && contains_sample_evidence(&claims) {
                    return Err(Error::PolicyDeny);
                }

                let claim_str = serde_json::to_string(&claims)?;

                // TODO: add policy filter support for other plugins
                if !core.policy_engine.evaluate(&endpoint, &claim_str).await? {
                    return Err(Error::PolicyDeny);
                }

                let response = plugin
                    .handle(&body, query, additional_path, request.method())
                    .await
                    .map_err(|e| Error::PluginInternalError { source: e })?;
                if plugin
                    .encrypted(&body, query, additional_path, request.method())
                    .await
                    .map_err(|e| Error::PluginInternalError { source: e })?
                {
                    let public_key = core.token_verifier.extract_tee_public_key(claims)?;
                    let jwe =
                        jwe(public_key, response).map_err(|e| Error::JweError { source: e })?;
                    let res = serde_json::to_string(&jwe)?;
                    return Ok(HttpResponse::Ok()
                        .content_type("application/json")
                        .body(res));
                }

                Ok(HttpResponse::Ok().content_type("text/xml").body(response))
            }
        }
    }
}
