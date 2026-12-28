use std::collections::HashSet;

use crate::{
    app::remote_content_manager::providers::proxy_provider::ThreadSafeProxyProvider,
    proxy::AnyOutboundHandler,
};

/// Collect members in provider order, retaining the first occurrence of a name.
pub async fn get_proxies_from_providers(
    providers: &Vec<ThreadSafeProxyProvider>,
    touch: bool,
) -> Vec<AnyOutboundHandler> {
    collect_proxies::<false>(providers, touch).await
}

pub(crate) async fn collect_proxies<const SMART: bool>(
    providers: &[ThreadSafeProxyProvider],
    touch: bool,
) -> Vec<AnyOutboundHandler> {
    let mut proxies = Vec::new();
    for provider in providers {
        let p = provider.read().await;
        if touch {
            // A lazy sweep started by this request must not also count
            // the same demand as a follow-up to its own result.
            if SMART && !crate::app::remote_content_manager::probing() {
                p.request_smart_recovery();
            }
            p.touch().await;
        }
        // Providers already return owned vectors. Reuse the first buffer and
        // move subsequent members instead of cloning every Arc a second time.
        let members = p.proxies().await;
        if proxies.is_empty() {
            proxies = members;
        } else {
            proxies.extend(members);
        }
    }
    if proxies.len() < 2 {
        return proxies;
    }

    // Borrow names only after the last await. In the usual case there are
    // no duplicates, hence no string copies or second pass over the list.
    let mut names = HashSet::with_capacity(proxies.len());
    let mut duplicates = Vec::new();
    for (index, proxy) in proxies.iter().enumerate() {
        if !names.insert(proxy.name()) {
            duplicates.push(index);
        }
    }
    if !duplicates.is_empty() {
        let mut duplicates = duplicates.into_iter().peekable();
        let mut index = 0;
        proxies.retain(|_| {
            let keep = duplicates.next_if_eq(&index).is_none();
            index += 1;
            keep
        });
    }
    proxies
}
