//! Client integration point for `luwe-services` and trusted Shell/Settings
//! connections. It carries only the C-R2 socket protocol and never grants a
//! role or a route by itself.

use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

use serde_json::{json, Value as Json};

use crate::ipc::{recv_message, send_datagram, send_message};
use crate::model::StreamCategory;
use crate::protocol::{
    AcquireParams, AcquireResult, BusSender, Context, ExecuteParams, Meta, NegotiateResult,
    PrepareRouteDelegationResult, ProcessRef, ProtocolError, Ref, RegisterRouteDelegateResult,
    ReleaseParams, Request, Response, RouteDelegationOffer, RouteDelegationRequest,
    ERR_INVALID_ARGUMENT, ERR_PROTOCOL_MISMATCH,
};
use crate::{PROTOCOL_MAJOR, PROTOCOL_MINOR};

pub struct AudioClient {
    stream: UnixStream,
    next_id: u64,
    authority_generation: String,
    capabilities: Vec<String>,
}

pub struct MediaHandle {
    pub stream: Ref,
    pub lease: Ref,
    pub handle_kind: String,
    pub media_offer: String,
    pub category: StreamCategory,
    pub fd: OwnedFd,
}

impl AudioClient {
    pub fn connect(socket_path: &Path) -> Result<Self, ProtocolError> {
        let stream = UnixStream::connect(socket_path).map_err(|_| {
            ProtocolError::with_detail(crate::protocol::ERR_AUTHORITY_UNAVAILABLE, "connect failed")
        })?;
        let mut client = Self {
            stream,
            next_id: 1,
            authority_generation: String::new(),
            capabilities: Vec::new(),
        };
        let negotiated: NegotiateResult =
            serde_json::from_value(client.call("negotiate", json!({"major": PROTOCOL_MAJOR}))?)
                .map_err(|_| ProtocolError::new(ERR_PROTOCOL_MISMATCH))?;
        if negotiated.major != PROTOCOL_MAJOR || negotiated.minor != PROTOCOL_MINOR {
            return Err(ProtocolError::new(ERR_PROTOCOL_MISMATCH));
        }
        client.authority_generation = negotiated.authority_generation;
        client.capabilities = negotiated.capabilities;
        Ok(client)
    }

    pub fn authority_generation(&self) -> &str {
        &self.authority_generation
    }

    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    pub fn call(&mut self, method: &str, params: Json) -> Result<Json, ProtocolError> {
        let id = self.next_id;
        self.next_id += 1;
        let request = Request {
            id,
            method: method.to_string(),
            params,
        };
        let bytes =
            serde_json::to_vec(&request).map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
        send_message(&mut self.stream, &bytes, &[]).map_err(|error| {
            ProtocolError::with_detail(crate::protocol::ERR_AUTHORITY_UNAVAILABLE, error.detail)
        })?;
        let message = recv_message(&mut self.stream).map_err(|error| {
            ProtocolError::with_detail(crate::protocol::ERR_AUTHORITY_UNAVAILABLE, error.detail)
        })?;
        let response: Response = serde_json::from_slice(&message.body)
            .map_err(|_| ProtocolError::new(crate::protocol::ERR_AUTHORITY_UNAVAILABLE))?;
        if let Some(error) = response.error {
            return Err(error);
        }
        response
            .result
            .ok_or_else(|| ProtocolError::new(crate::protocol::ERR_AUTHORITY_UNAVAILABLE))
    }

    pub fn read(&mut self, filter: Option<&Ref>) -> Result<Json, ProtocolError> {
        let params = match filter {
            Some(filter) => json!({"filter": filter}),
            None => json!({}),
        };
        self.call("read", params)
    }

    pub fn subscribe(&mut self, cursor: Option<&str>) -> Result<Json, ProtocolError> {
        let params = match cursor {
            Some(cursor) => json!({"cursor": cursor}),
            None => json!({}),
        };
        self.call("subscribe", params)
    }

    pub fn reserve_request_id(&mut self) -> Result<String, ProtocolError> {
        let value = self.call("reserve_request_id", json!({}))?;
        value
            .get("request_id")
            .and_then(Json::as_str)
            .map(str::to_string)
            .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
    }

    pub fn acquire(&mut self, params: &AcquireParams) -> Result<AcquireResult, ProtocolError> {
        let value = self.call(
            "acquire",
            serde_json::to_value(params).map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
        )?;
        serde_json::from_value(value).map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))
    }

    pub fn execute(&mut self, params: &ExecuteParams) -> Result<Json, ProtocolError> {
        self.call(
            "execute",
            serde_json::to_value(params).map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
        )
    }

    pub fn release(&mut self, lease: &Ref, capability: &str) -> Result<Json, ProtocolError> {
        let params = ReleaseParams {
            lease: lease.clone(),
            capability: capability.to_string(),
        };
        self.call(
            "release",
            serde_json::to_value(params).map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
        )
    }

    pub fn take_media_handle(&mut self, offer: &str) -> Result<MediaHandle, ProtocolError> {
        let id = self.next_id;
        self.next_id += 1;
        let request = Request {
            id,
            method: "take_media_handle".to_string(),
            params: json!({"media_offer": offer}),
        };
        let bytes =
            serde_json::to_vec(&request).map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
        send_message(&mut self.stream, &bytes, &[]).map_err(|error| {
            ProtocolError::with_detail(crate::protocol::ERR_AUTHORITY_UNAVAILABLE, error.detail)
        })?;
        let message = recv_message(&mut self.stream).map_err(|error| {
            ProtocolError::with_detail(crate::protocol::ERR_AUTHORITY_UNAVAILABLE, error.detail)
        })?;
        let response: Response = serde_json::from_slice(&message.body)
            .map_err(|_| ProtocolError::new(crate::protocol::ERR_AUTHORITY_UNAVAILABLE))?;
        if let Some(error) = response.error {
            return Err(error);
        }
        let result = response
            .result
            .ok_or_else(|| ProtocolError::new(crate::protocol::ERR_AUTHORITY_UNAVAILABLE))?;
        let mut fds = message.fds.into_iter();
        let fd = fds
            .next()
            .ok_or_else(|| ProtocolError::new(crate::protocol::ERR_NOT_AVAILABLE))?;
        if fds.next().is_some() {
            return Err(ProtocolError::new(crate::protocol::ERR_NOT_AVAILABLE));
        }
        Ok(MediaHandle {
            stream: extract_ref(&result, "stream")?,
            lease: extract_ref(&result, "lease")?,
            handle_kind: result
                .get("handle_kind")
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_string(),
            media_offer: offer.to_string(),
            category: result
                .get("category")
                .and_then(Json::as_str)
                .and_then(StreamCategory::parse)
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
            fd,
        })
    }

    pub fn confirm_media(&mut self, handle: &MediaHandle) -> Result<Json, ProtocolError> {
        let frame = serde_json::to_vec(&json!({
            "method": "confirm_media",
            "media_offer": handle.media_offer,
            "direction": handle.category.as_str(),
        }))
        .map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
        send_datagram(handle.fd.as_raw_fd(), &frame).map_err(|error| {
            ProtocolError::with_detail(crate::protocol::ERR_AUTHORITY_UNAVAILABLE, error.detail)
        })?;
        self.call("confirm_media", json!({"media_offer": handle.media_offer}))
    }

    fn revision(&mut self) -> Result<u64, ProtocolError> {
        let readback = self.read(None)?;
        readback
            .get("revision")
            .and_then(Json::as_u64)
            .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
    }

    /// Reserve an ID, acquire the lease and execute it with a current revision.
    #[allow(clippy::too_many_arguments)]
    pub fn perform(
        &mut self,
        context: &Context,
        action: &str,
        target: &Ref,
        binding: Option<&Ref>,
        ttl_ms: Option<u32>,
        intent: Option<Json>,
        payload: Json,
    ) -> Result<Json, ProtocolError> {
        let lease = self.acquire(&AcquireParams {
            target: target.clone(),
            binding: binding.cloned(),
            action: action.to_string(),
            context: context.clone(),
            ttl_ms,
            intent,
        })?;
        let request_id = self.reserve_request_id()?;
        let expected_revision = self.revision()?;
        self.execute(&ExecuteParams {
            meta: Meta {
                request_id,
                authority_generation: self.authority_generation.clone(),
                context: context.clone(),
                expected_revision,
            },
            target: target.clone(),
            binding: binding.cloned(),
            lease: lease.lease,
            capability: lease.capability,
            revocation_epoch: lease.revocation_epoch,
            action: action.to_string(),
            payload,
        })
    }

    pub fn create_stream(
        &mut self,
        context: &Context,
        domain: &Ref,
        category: &str,
    ) -> Result<Json, ProtocolError> {
        self.perform(
            context,
            "create_stream",
            domain,
            None,
            None,
            None,
            json!({"category": category}),
        )
    }

    pub fn authorize_route_endpoint(
        &mut self,
        context: &Context,
        endpoint: &Ref,
        binding: &Ref,
        ttl_ms: Option<u32>,
    ) -> Result<AcquireResult, ProtocolError> {
        self.acquire(&AcquireParams {
            target: endpoint.clone(),
            binding: Some(binding.clone()),
            action: "authorize_route_endpoint".to_string(),
            context: context.clone(),
            ttl_ms,
            intent: None,
        })
    }

    pub fn route(
        &mut self,
        context: &Context,
        stream: &Ref,
        binding: &Ref,
        payload: Json,
    ) -> Result<Json, ProtocolError> {
        self.perform(context, "route", stream, Some(binding), None, None, payload)
    }

    pub fn open_media(
        &mut self,
        context: &Context,
        action: &str,
        stream: &Ref,
        binding: &Ref,
    ) -> Result<Json, ProtocolError> {
        self.perform(
            context,
            action,
            stream,
            Some(binding),
            None,
            None,
            json!({}),
        )
    }

    pub fn stop_media(&mut self, context: &Context, stream: &Ref) -> Result<Json, ProtocolError> {
        self.perform(context, "stop_media", stream, None, None, None, json!({}))
    }

    pub fn close_stream(&mut self, context: &Context, stream: &Ref) -> Result<Json, ProtocolError> {
        self.perform(context, "close_stream", stream, None, None, None, json!({}))
    }

    pub fn renew_media(
        &mut self,
        context: &Context,
        stream: &Ref,
        binding: &Ref,
        previous_lease: &Ref,
    ) -> Result<Json, ProtocolError> {
        self.perform(
            context,
            "renew_media",
            stream,
            Some(binding),
            None,
            None,
            json!({"previous_lease": previous_lease}),
        )
    }

    pub fn set_session_route(
        &mut self,
        context: &Context,
        route: &Ref,
        binding: &Ref,
        direction: &str,
        endpoint: &Ref,
    ) -> Result<Json, ProtocolError> {
        let intent = json!({"direction": direction, "endpoint": endpoint});
        self.perform(
            context,
            "set_session_route",
            route,
            Some(binding),
            None,
            Some(intent.clone()),
            intent,
        )
    }

    pub fn set_stream_level(
        &mut self,
        context: &Context,
        stream: &Ref,
        binding: &Ref,
        payload: Json,
    ) -> Result<Json, ProtocolError> {
        self.perform(
            context,
            "set_stream_level",
            stream,
            Some(binding),
            None,
            None,
            payload,
        )
    }

    pub fn system_write(
        &mut self,
        context: &Context,
        action: &str,
        target: &Ref,
        intent: Json,
    ) -> Result<Json, ProtocolError> {
        self.perform(
            context,
            action,
            target,
            None,
            None,
            Some(intent.clone()),
            intent,
        )
    }

    pub fn register_route_delegate(
        &mut self,
        context: &Context,
    ) -> Result<RegisterRouteDelegateResult, ProtocolError> {
        let value = self.call("register_route_delegate", json!({"context": context}))?;
        serde_json::from_value(value).map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))
    }

    pub fn register_route_request(
        &mut self,
        sender: &BusSender,
        request: &RouteDelegationRequest,
    ) -> Result<Json, ProtocolError> {
        self.call(
            "register_route_request",
            json!({"sender": sender, "request": request}),
        )
    }

    pub fn get_route_delegation(
        &mut self,
        sender: &BusSender,
        request_id: &str,
    ) -> Result<RouteDelegationOffer, ProtocolError> {
        let value = self.call(
            "get_route_delegation",
            json!({"sender": sender, "request_id": request_id}),
        )?;
        serde_json::from_value(value).map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))
    }

    pub fn prepare_route_delegation(
        &mut self,
        offer: &RouteDelegationOffer,
        request: &RouteDelegationRequest,
    ) -> Result<PrepareRouteDelegationResult, ProtocolError> {
        let value = self.call(
            "prepare_route_delegation",
            json!({"offer": offer, "request": request}),
        )?;
        serde_json::from_value(value).map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))
    }

    pub fn finish_route_delegation(
        &mut self,
        request_id: &str,
        decision: &str,
    ) -> Result<Json, ProtocolError> {
        self.call(
            "finish_route_delegation",
            json!({"request_id": request_id, "decision": decision}),
        )
    }

    pub fn acquire_delegated_route(
        &mut self,
        offer: &RouteDelegationOffer,
        request: &RouteDelegationRequest,
        origin_process: &ProcessRef,
    ) -> Result<AcquireResult, ProtocolError> {
        let value = self.call(
            "acquire_delegated_route",
            json!({"offer": offer, "request": request, "origin_process": origin_process}),
        )?;
        serde_json::from_value(value).map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))
    }

    pub fn cancel_route_delegation(
        &mut self,
        offer: &RouteDelegationOffer,
        origin_process: &ProcessRef,
    ) -> Result<Json, ProtocolError> {
        self.call(
            "cancel_route_delegation",
            json!({"offer": offer, "origin_process": origin_process}),
        )
    }

    pub fn execute_delegated_route(
        &mut self,
        context: &Context,
        offer: &RouteDelegationOffer,
        request: &RouteDelegationRequest,
        origin_process: &ProcessRef,
    ) -> Result<Json, ProtocolError> {
        let lease = self.acquire_delegated_route(offer, request, origin_process)?;
        let request_id = self.reserve_request_id()?;
        let expected_revision = self.revision()?;
        self.execute(&ExecuteParams {
            meta: Meta {
                request_id,
                authority_generation: self.authority_generation.clone(),
                context: context.clone(),
                expected_revision,
            },
            target: request.target.clone(),
            binding: Some(request.binding.clone()),
            lease: lease.lease,
            capability: lease.capability,
            revocation_epoch: lease.revocation_epoch,
            action: "set_session_route".into(),
            payload: request.intent.clone(),
        })
    }
}

fn extract_ref(value: &Json, key: &str) -> Result<Ref, ProtocolError> {
    serde_json::from_value(
        value
            .get(key)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
    )
    .map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))
}
