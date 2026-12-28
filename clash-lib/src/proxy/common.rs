#[macro_export]
macro_rules! impl_default_connector {
    ($handler:ident) => {
        #[async_trait]
        impl DialWithConnector for $handler {
            fn support_dialer(&self) -> Option<&str> {
                self.opts.common_opts.connector.as_deref()
            }

            fn fixed_endpoint(&self) -> Option<(std::borrow::Cow<'_, str>, u16)> {
                Some((self.opts.server.as_str().into(), self.opts.port))
            }

            async fn register_connector(&self, connector: Arc<dyn RemoteConnector>) {
                let mut m = self.connector.write().await;
                *m = Some(connector);
            }
        }
    };
}
