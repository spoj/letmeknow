//! Wake decisions use authenticated device keys and validated chat addresses before
//! any formatting for the terminal or log.

use lmk_node::Event;
use lmk_proto::Bytes;
use lmk_proto::group::{RouteHeader, fingerprint};
use std::collections::BTreeSet;

pub(crate) fn targets(
    me: &Bytes, author: &Bytes, to: &[Bytes], header: &RouteHeader,
    reply: Option<String>, urgent: bool, active: impl IntoIterator<Item = String>,
) -> BTreeSet<String> {
    let mut targets = BTreeSet::new();
    if urgent || (!to.is_empty() && to.contains(&Bytes::from(fingerprint(&me.0)))) {
        targets.insert(String::new());
    }
    for (key, route) in &header.dst {
        if key == me { targets.insert(route.clone()); }
    }
    targets.extend(reply);
    if urgent { targets.extend(active); }
    if author == me { targets.remove(&header.src); }
    targets
}

pub(crate) fn wakes_all(event: &Event, me: &Bytes) -> bool {
    match event {
        Event::Lost(lost) => lost.member.key != *me,
        Event::Removed { .. } | Event::SendFailed { .. } | Event::Warning { .. } => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_reply_and_urgent_targets_exclude_only_the_actual_author() {
        let (me, peer) = (Bytes(vec![1; 32]), Bytes(vec![2; 32]));
        let (a, b) = ("aaaaaaaaaaaaaaaa".to_owned(), "bbbbbbbbbbbbbbbb".to_owned());
        let header = RouteHeader { v: 1, src: a.clone(), dst: vec![(me.clone(), a.clone()), (peer.clone(), b.clone())] };
        let bare = [Bytes::from(fingerprint(&me.0))];
        assert_eq!(targets(&me, &peer, &[], &header, None, false, []), BTreeSet::from([a.clone()]));
        assert_eq!(targets(&me, &me, &bare, &header, Some(b.clone()), false, []), BTreeSet::from([String::new(), b.clone()]));
        let live = [a.clone(), b.clone()];
        assert_eq!(targets(&me, &me, &[], &header, None, true, live.clone()), BTreeSet::from([String::new(), b]));
        assert_eq!(targets(&me, &me, &[], &RouteHeader::default(), None, true, live.clone()), BTreeSet::from(live));
    }
}
