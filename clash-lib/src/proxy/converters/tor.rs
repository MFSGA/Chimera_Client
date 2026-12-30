use crate::{
    config::internal::proxy::{OutboundTor, reject_dialer},
    proxy::tor::{Handler, HandlerOptions},
};

impl TryFrom<OutboundTor> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundTor) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundTor> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundTor) -> Result<Self, Self::Error> {
        reject_dialer("tor", s.connect_via.as_deref())?;
        Handler::new(HandlerOptions {
            name: s.name.to_owned(),
            interface: s.interface.clone(),
            routing_mark: s.routing_mark,
        })
    }
}
