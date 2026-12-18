//! Server-sent invalidation events. Payloads carry only topic and id; clients refetch
//! through the normal authorized endpoints.

use std::convert::Infallible;
use std::time::Duration;

use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use futures::stream::Stream;
use tokio::sync::broadcast::error::RecvError;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::Principal;
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(stream))
}

#[utoipa::path(get, path = "/api/v1/stream", tag = "overview", responses((status = 200, description = "text/event-stream of {topic, id} invalidations")))]
pub async fn stream(State(state): State<AppState>, _p: Principal) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let mut rx = state.stream.subscribe();
    let s = async_stream::stream! {
        loop {
            match rx.recv().await {
                Ok(ev) => yield Ok(Event::default().event("invalidate").json_data(ev).unwrap_or_default()),
                // Lagged receivers get a full refresh hint.
                Err(RecvError::Lagged(_)) => yield Ok(Event::default().event("invalidate").data(r#"{"topic":"*","id":null}"#)),
                Err(RecvError::Closed) => break,
            }
        }
    };
    Sse::new(s).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}
