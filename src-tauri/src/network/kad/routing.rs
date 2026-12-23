use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;

use super::dht_common;
use super::ip_filter;
use super::types::*;

/// eMule HR2S(1): per-zone `m_tNextBigTimer` after a successful OnBigTimer.
const BIG_TIMER_INTERVAL_SECS: i64 = 3600;
/// eMule SEC(10): `StartTimer` initial delay; also `m_tBigTimer` gap after success.
const BIG_TIMER_INITIAL_SECS: i64 = 10;
/// eMule `CKademlia::Process`: `m_tBigTimer = tNow + SEC(10)` after each successful RandomLookup.
const BIG_TIMER_GLOBAL_GAP_SECS: i64 = 10;
/// eMule Opcodes.h `KADEMLIADISCONNECTDELAY` (20 minutes).
const KAD_DISCONNECT_DELAY_SECS: i64 = 20 * 60;
/// eMule: `uLastContact + KADEMLIADISCONNECTDELAY - MIN2S(5)` bypasses per-zone big timer.
const BIG_TIMER_DISCONNECT_BYPASS_SECS: i64 = KAD_DISCONNECT_DELAY_SECS - 5 * 60;
/// eMule MIN2S(1): per-zone small timer fires every minute for liveness probing.
const SMALL_TIMER_INTERVAL_SECS: i64 = 60;

pub fn kad_version_name(version: u8) -> &'static str {
    match version {
        KADEMLIA_VERSION1_46C => "Kad1 (0.46c)",
        KADEMLIA_VERSION2_47A => "Kad2 (0.47a)",
        KADEMLIA_VERSION3_47B => "Kad2 (0.47b)",
        KADEMLIA_VERSION4_47C => "Kad2 (0.47c)",
        KADEMLIA_VERSION5_48A => "Kad2 (0.48a)",
        KADEMLIA_VERSION6_49ABETA => "Kad2 (0.49a-beta)",
        KADEMLIA_VERSION7_49A => "Kad2 (0.49a)",
        KADEMLIA_VERSION8_49B => "Kad2 (0.49b)",
        KADEMLIA_VERSION9_50A => "Kad2 (0.50a+)",
        _ => "Unknown",
    }
}

/// eMule RoutingBin.cpp limits
const MAX_CONTACTS_IP: u32 = 1;
const MAX_CONTACTS_SUBNET: u32 = 10;
const MAX_CONTACTS_SUBNET_PER_BIN: usize = 2;

fn subnet_key(ip: Ipv4Addr) -> u32 {
    let octets = ip.octets();
    u32::from_be_bytes([octets[0], octets[1], octets[2], 0])
}

// ---------------------------------------------------------------------------
// RoutingBin -- leaf container (eMule CRoutingBin)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct RoutingBin {
    contacts: VecDeque<KadContact>,
}

impl RoutingBin {
    fn new() -> Self {
        RoutingBin {
            contacts: VecDeque::with_capacity(K_BUCKET_SIZE),
        }
    }

    fn len(&self) -> usize {
        self.contacts.len()
    }

    fn remaining(&self) -> usize {
        K_BUCKET_SIZE.saturating_sub(self.contacts.len())
    }

    fn get_contact(&self, id: &KadId) -> Option<&KadContact> {
        self.contacts.iter().find(|c| c.id == *id)
    }

    fn get_contact_mut(&mut self, id: &KadId) -> Option<&mut KadContact> {
        self.contacts.iter_mut().find(|c| c.id == *id)
    }

    fn push_to_bottom(&mut self, id: &KadId) {
        if let Some(pos) = self.contacts.iter().position(|c| c.id == *id) {
            if let Some(contact) = self.contacts.remove(pos) {
                self.contacts.push_back(contact);
            }
        }
    }

    /// eMule RoutingBin::AddContact -- check per-bin subnet limit, add if space.
    /// Global IP/subnet checks are done by the caller (RoutingTable).
    fn add_contact(&mut self, contact: KadContact) -> bool {
        if self.contacts.iter().any(|c| c.id == contact.id) {
            return false;
        }
        let snet = subnet_key(contact.ip);
        let same_subnets = self
            .contacts
            .iter()
            .filter(|c| subnet_key(c.ip) == snet)
            .count();
        if same_subnets >= MAX_CONTACTS_SUBNET_PER_BIN && !ip_filter::is_lan_ip(contact.ip) {
            return false;
        }
        if self.contacts.len() < K_BUCKET_SIZE {
            self.contacts.push_back(contact);
            return true;
        }
        false
    }

    fn remove_contact(&mut self, id: &KadId) -> Option<KadContact> {
        if let Some(pos) = self.contacts.iter().position(|c| c.id == *id) {
            self.contacts.remove(pos)
        } else {
            None
        }
    }

    /// Admit a freshly *verified* contact into a full bin by evicting the
    /// least-recently-seen *unverified* contact.
    ///
    /// Called only when the bin is full and the owning zone cannot split,
    /// i.e. the alternative is dropping `contact` outright. A verified
    /// contact has completed the Kad2 handshake (its IP is confirmed and
    /// it answered with a valid UDP key), so it is strictly more
    /// trustworthy than an unverified squatter. We never evict a verified
    /// contact, so this can only raise the bin's overall trust level —
    /// never regress it — and it strengthens poisoning resistance by
    /// letting confirmed nodes displace unconfirmed ones. The front of the
    /// `VecDeque` is the least-recently-seen entry (fresh contacts are
    /// pushed to the back), so the first unverified contact found is the
    /// best eviction candidate.
    ///
    /// Returns the evicted contact's IP on success so the caller can keep
    /// the routing table's global IP/subnet accounting consistent; returns
    /// `None` (leaving `contact` dropped) when no replacement was made.
    fn replace_unverified(&mut self, contact: KadContact) -> Option<Ipv4Addr> {
        if self.contacts.iter().any(|c| c.id == contact.id) {
            return None;
        }
        let pos = self.contacts.iter().position(|c| !c.verified)?;
        // Honour the per-bin subnet diversity cap as if adding fresh, but
        // exclude the victim (it is about to leave the bin).
        let snet = subnet_key(contact.ip);
        let same_subnets = self
            .contacts
            .iter()
            .enumerate()
            .filter(|(i, c)| *i != pos && subnet_key(c.ip) == snet)
            .count();
        if same_subnets >= MAX_CONTACTS_SUBNET_PER_BIN && !ip_filter::is_lan_ip(contact.ip) {
            return None;
        }
        let victim = self.contacts.remove(pos)?;
        self.contacts.push_back(contact);
        Some(victim.ip)
    }

    /// eMule RoutingBin::ChangeContactIPAddress -- validate and apply IP change.
    fn change_contact_ip(
        &mut self,
        id: &KadId,
        new_ip: Ipv4Addr,
        global_ip_count: &HashMap<Ipv4Addr, u32>,
        global_subnet_count: &HashMap<u32, u32>,
    ) -> bool {
        let contact = match self.contacts.iter().find(|c| c.id == *id) {
            Some(c) => c,
            None => return false,
        };
        if contact.ip == new_ip {
            return true;
        }

        let ip_count = global_ip_count.get(&new_ip).copied().unwrap_or(0);
        if ip_count >= MAX_CONTACTS_IP {
            return false;
        }

        let old_snet = subnet_key(contact.ip);
        let new_snet = subnet_key(new_ip);
        if old_snet != new_snet {
            let is_lan = ip_filter::is_lan_ip(new_ip);
            if !is_lan {
                let snet_count = global_subnet_count.get(&new_snet).copied().unwrap_or(0);
                if snet_count >= MAX_CONTACTS_SUBNET {
                    return false;
                }
                let bin_count = self
                    .contacts
                    .iter()
                    .filter(|c| subnet_key(c.ip) == new_snet)
                    .count();
                if bin_count >= MAX_CONTACTS_SUBNET_PER_BIN {
                    return false;
                }
            }
        }

        if let Some(c) = self.contacts.iter_mut().find(|c| c.id == *id) {
            c.set_ip(new_ip);
        }
        true
    }

    /// eMule RoutingBin::GetClosestTo -- collect contacts filtered by type+verified,
    /// keyed by (XOR distance, ip, udp_port) so two distinct contacts that
    /// happen to share the same KadId (stale duplicates across zones, or a
    /// contact we are migrating by IP) never silently overwrite each other.
    fn get_closest_to(
        &self,
        max_type: u8,
        target: &KadId,
        max_required: usize,
        require_verified: bool,
        result: &mut BTreeMap<(KadId, Ipv4Addr, u16), KadContact>,
    ) {
        for c in &self.contacts {
            if c.contact_type <= max_type && (!require_verified || c.verified) {
                let dist = target.xor_distance(&c.id);
                result.insert((dist, c.ip, c.udp_port), c.clone());
            }
        }
        while result.len() > max_required {
            result.pop_last();
        }
    }
}

// ---------------------------------------------------------------------------
// RoutingZone -- binary tree node (eMule CRoutingZone)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct RoutingZone {
    children: Option<Box<(RoutingZone, RoutingZone)>>,
    bin: Option<RoutingBin>,
    level: u32,
    zone_index: KadId,
    /// eMule `CKademlia::AddEvent` order — `std::map` iteration over zone pointers; we use
    /// monotonic assignment on split / consolidate so leaf order matches creation sequence.
    event_order: u64,
    next_big_timer: i64,
    next_small_timer: i64,
}

impl RoutingZone {
    fn new_leaf(level: u32, zone_index: KadId, event_order: u64) -> Self {
        let now = chrono::Utc::now().timestamp();
        RoutingZone {
            children: None,
            bin: Some(RoutingBin::new()),
            level,
            zone_index,
            event_order,
            next_big_timer: now + BIG_TIMER_INITIAL_SECS,
            next_small_timer: now + (zone_index.chunk(3) as i64 % 3600),
        }
    }

    fn is_leaf(&self) -> bool {
        self.bin.is_some()
    }

    fn can_split(&self) -> bool {
        if self.level >= 127 {
            return false;
        }
        let bin = match &self.bin {
            Some(b) => b,
            None => return false,
        };
        (self.zone_index.less_than_u32(KK as u32) || self.level < KBASE as u32)
            && bin.len() == K_BUCKET_SIZE
    }

    fn gen_sub_zone(
        level: u32,
        parent_index: &KadId,
        side: usize,
        order_gen: &mut u64,
    ) -> RoutingZone {
        let mut new_index = *parent_index;
        new_index.shift_left(1);
        if side != 0 {
            new_index.add_u32(1);
        }
        let id = *order_gen;
        *order_gen += 1;
        RoutingZone::new_leaf(level + 1, new_index, id)
    }

    fn split(&mut self, local_id: &KadId, order_gen: &mut u64, dropped_ips: &mut Vec<Ipv4Addr>) {
        let bin = match self.bin.take() {
            Some(b) => b,
            None => return,
        };

        // eMule GenSubZone(0) then GenSubZone(1) — lower pointer / registration id first.
        let mut child0 = Self::gen_sub_zone(self.level, &self.zone_index, 0, order_gen);
        let mut child1 = Self::gen_sub_zone(self.level, &self.zone_index, 1, order_gen);

        for contact in bin.contacts {
            let distance = local_id.xor_distance(&contact.id);
            let side = distance.get_bit_number(self.level);
            let ip = contact.ip;
            let target_bin = if side == 0 {
                child0.bin.as_mut()
            } else {
                child1.bin.as_mut()
            };
            let added = if let Some(bin) = target_bin {
                bin.add_contact(contact)
            } else {
                false
            };
            if !added {
                dropped_ips.push(ip);
            }
        }

        self.children = Some(Box::new((child0, child1)));
    }

    /// eMule CRoutingZone::Consolidate -- merge sibling leaves when sparse.
    fn consolidate(&mut self, order_gen: &mut u64, dropped_ips: &mut Vec<Ipv4Addr>) -> u32 {
        if self.is_leaf() {
            return 0;
        }
        let mut merge_count = 0u32;

        if let Some(children) = &mut self.children {
            if !children.0.is_leaf() {
                merge_count += children.0.consolidate(order_gen, dropped_ips);
            }
            if !children.1.is_leaf() {
                merge_count += children.1.consolidate(order_gen, dropped_ips);
            }
        }

        let should_merge = if let Some(children) = &self.children {
            children.0.is_leaf()
                && children.1.is_leaf()
                && children.0.get_num_contacts() + children.1.get_num_contacts()
                    < (K_BUCKET_SIZE / 2) as u32
        } else {
            false
        };

        if should_merge {
            let Some(children) = self.children.take() else {
                return merge_count;
            };
            let mut new_bin = RoutingBin::new();
            if let Some(bin0) = children.0.bin {
                for c in bin0.contacts {
                    let ip = c.ip;
                    if !new_bin.add_contact(c) {
                        dropped_ips.push(ip);
                    }
                }
            }
            if let Some(bin1) = children.1.bin {
                for c in bin1.contacts {
                    let ip = c.ip;
                    if !new_bin.add_contact(c) {
                        dropped_ips.push(ip);
                    }
                }
            }
            self.bin = Some(new_bin);
            // eMule StartTimer(): new leaf registration + reset big timer
            self.event_order = *order_gen;
            *order_gen += 1;
            let now = chrono::Utc::now().timestamp();
            self.next_big_timer = now + BIG_TIMER_INITIAL_SECS;
            self.next_small_timer = now + (self.zone_index.chunk(3) as i64 % 3600);
            merge_count += 1;
        }

        merge_count
    }

    fn get_num_contacts(&self) -> u32 {
        if let Some(bin) = &self.bin {
            bin.len() as u32
        } else if let Some(children) = &self.children {
            children
                .0
                .get_num_contacts()
                .saturating_add(children.1.get_num_contacts())
        } else {
            0
        }
    }

    // -- Tree traversal helpers --

    fn find_bin(&self, distance: &KadId) -> Option<&RoutingBin> {
        if let Some(bin) = &self.bin {
            return Some(bin);
        }
        if let Some(children) = &self.children {
            let side = distance.get_bit_number(self.level);
            if side == 0 {
                children.0.find_bin(distance)
            } else {
                children.1.find_bin(distance)
            }
        } else {
            tracing::error!("zone is neither leaf nor internal at level {}", self.level);
            None
        }
    }

    fn find_bin_mut(&mut self, distance: &KadId) -> Option<&mut RoutingBin> {
        if let Some(ref mut bin) = self.bin {
            return Some(bin);
        }
        if let Some(children) = &mut self.children {
            let side = distance.get_bit_number(self.level);
            if side == 0 {
                children.0.find_bin_mut(distance)
            } else {
                children.1.find_bin_mut(distance)
            }
        } else {
            tracing::error!("zone is neither leaf nor internal at level {}", self.level);
            None
        }
    }

    /// Attempt to add a new contact into the tree. Returns true if added.
    /// Handles splitting when the bin is full and the zone is allowed to split.
    fn add(
        &mut self,
        contact: KadContact,
        local_id: &KadId,
        global_ip_count: &HashMap<Ipv4Addr, u32>,
        global_subnet_count: &HashMap<u32, u32>,
        order_gen: &mut u64,
        split_dropped_ips: &mut Vec<Ipv4Addr>,
    ) -> AddResult {
        if !self.is_leaf() {
            if let Some(children) = &mut self.children {
                let distance = local_id.xor_distance(&contact.id);
                let side = distance.get_bit_number(self.level);
                return if side == 0 {
                    children.0.add(
                        contact,
                        local_id,
                        global_ip_count,
                        global_subnet_count,
                        order_gen,
                        split_dropped_ips,
                    )
                } else {
                    children.1.add(
                        contact,
                        local_id,
                        global_ip_count,
                        global_subnet_count,
                        order_gen,
                        split_dropped_ips,
                    )
                };
            }
        }

        let bin = match self.bin.as_mut() {
            Some(b) => b,
            None => return AddResult::Failed,
        };

        if bin.get_contact(&contact.id).is_some() {
            return AddResult::Existing;
        }

        if bin.remaining() > 0 {
            if check_global_limits(contact.ip, global_ip_count, global_subnet_count) {
                if bin.add_contact(contact) {
                    return AddResult::Added;
                }
            }
            return AddResult::Rejected;
        }

        if self.can_split() {
            self.split(local_id, order_gen, split_dropped_ips);
            if let Some(children) = &mut self.children {
                let distance = local_id.xor_distance(&contact.id);
                let side = distance.get_bit_number(self.level);
                return if side == 0 {
                    children.0.add(
                        contact,
                        local_id,
                        global_ip_count,
                        global_subnet_count,
                        order_gen,
                        split_dropped_ips,
                    )
                } else {
                    children.1.add(
                        contact,
                        local_id,
                        global_ip_count,
                        global_subnet_count,
                        order_gen,
                        split_dropped_ips,
                    )
                };
            }
        }

        // The bin is full and this zone cannot split, so eMule would drop
        // `contact` here. If `contact` is verified, first try to upgrade the
        // bin's quality by evicting an unverified squatter instead (see
        // `RoutingBin::replace_unverified`). Intentional divergence from
        // eMule 0.50a (which drops the newcomer). The evicted IP is funnelled
        // through `split_dropped_ips` so `RoutingTable::insert` removes it
        // from the global IP/subnet accounting, exactly as it does for IPs
        // dropped during a split. Global limits are evaluated as if the
        // victim is already gone so a same-IP / same-/24 replacement is not
        // spuriously rejected.
        if contact.verified {
            if let Some(bin) = self.bin.as_mut() {
                let victim_ip = bin.contacts.iter().find(|c| !c.verified).map(|c| c.ip);
                if let Some(victim_ip) = victim_ip {
                    if check_global_limits_replacing(
                        contact.ip,
                        Some(victim_ip),
                        global_ip_count,
                        global_subnet_count,
                    ) {
                        if let Some(evicted_ip) = bin.replace_unverified(contact) {
                            split_dropped_ips.push(evicted_ip);
                            return AddResult::Added;
                        }
                    }
                }
            }
        }

        AddResult::Rejected
    }

    /// eMule GetClosestTo -- recursive tree traversal, closer child first.
    fn get_closest_to(
        &self,
        max_type: u8,
        target: &KadId,
        distance: &KadId,
        max_required: usize,
        require_verified: bool,
        result: &mut BTreeMap<(KadId, Ipv4Addr, u16), KadContact>,
    ) {
        if let Some(bin) = &self.bin {
            bin.get_closest_to(max_type, target, max_required, require_verified, result);
            return;
        }

        if let Some(children) = &self.children {
            let closer = distance.get_bit_number(self.level);
            if closer == 0 {
                children.0.get_closest_to(
                    max_type,
                    target,
                    distance,
                    max_required,
                    require_verified,
                    result,
                );
                if result.len() < max_required {
                    children.1.get_closest_to(
                        max_type,
                        target,
                        distance,
                        max_required,
                        require_verified,
                        result,
                    );
                }
            } else {
                children.1.get_closest_to(
                    max_type,
                    target,
                    distance,
                    max_required,
                    require_verified,
                    result,
                );
                if result.len() < max_required {
                    children.0.get_closest_to(
                        max_type,
                        target,
                        distance,
                        max_required,
                        require_verified,
                        result,
                    );
                }
            }
        }
    }

    fn collect_all_contacts<'a>(&'a self, out: &mut Vec<&'a KadContact>) {
        if let Some(bin) = &self.bin {
            out.extend(bin.contacts.iter());
        } else if let Some(children) = &self.children {
            children.0.collect_all_contacts(out);
            children.1.collect_all_contacts(out);
        }
    }

    /// eMule TopDepth(iDepth) -- collect contacts from top 2^depth buckets.
    fn top_depth(&self, depth: usize, result: &mut Vec<KadContact>) {
        if self.is_leaf() {
            if let Some(bin) = &self.bin {
                for c in &bin.contacts {
                    result.push(c.clone());
                }
            }
        } else if depth == 0 {
            self.random_bin(result);
        } else if let Some(children) = &self.children {
            children.0.top_depth(depth - 1, result);
            children.1.top_depth(depth - 1, result);
        }
    }

    fn random_bin(&self, result: &mut Vec<KadContact>) {
        if self.is_leaf() {
            if let Some(bin) = &self.bin {
                for c in &bin.contacts {
                    result.push(c.clone());
                }
            }
        } else if let Some(children) = &self.children {
            let side = rand::Rng::gen_range(&mut rand::thread_rng(), 0..2);
            if side == 0 {
                children.0.random_bin(result);
            } else {
                children.1.random_bin(result);
            }
        }
    }

    /// eMule RandomLookup -- generate a random target ID in this zone's key space.
    fn random_lookup_target(&self, local_id: &KadId) -> KadId {
        let mut prefix = self.zone_index;
        prefix.shift_left(128 - self.level);
        let random = KadId::random_with_prefix(&prefix, self.level);
        random.xor_distance(local_id)
    }

    /// eMule `CRoutingZone::OnBigTimer` for a **leaf** only (caller iterates zones).
    fn try_big_timer_on_leaf(
        &mut self,
        now: i64,
        local_id: &KadId,
        last_kad_contact: Option<i64>,
        global_deadline: &mut i64,
    ) -> Option<KadId> {
        debug_assert!(self.is_leaf());
        if now < *global_deadline {
            return None;
        }

        let zone_time_ok = now >= self.next_big_timer
            || last_kad_contact.is_some_and(|t| now >= t + BIG_TIMER_DISCONNECT_BYPASS_SECS);
        if !zone_time_ok {
            return None;
        }

        let bin = self.bin.as_ref()?;
        let qualifies = self.zone_index.less_than_u32(KK as u32)
            || self.level < KBASE as u32
            || bin.remaining() as f64 >= K_BUCKET_SIZE as f64 * 0.8;
        if !qualifies {
            return None;
        }

        let target = self.random_lookup_target(local_id);
        self.next_big_timer = now + BIG_TIMER_INTERVAL_SECS;
        *global_deadline = now + BIG_TIMER_GLOBAL_GAP_SECS;
        Some(target)
    }

    /// eMule OnSmallTimer -- probe oldest contact, remove expired dead contacts.
    /// Contacts in `in_use_contacts` are not removed even if dead+expired (eMule InUse check).
    fn on_small_timer(
        &mut self,
        now: i64,
        to_probe: &mut Vec<KadContact>,
        ips_removed: &mut Vec<Ipv4Addr>,
        in_use_contacts: &HashMap<KadId, u32>,
    ) {
        if !self.is_leaf() {
            if let Some(children) = &mut self.children {
                children
                    .0
                    .on_small_timer(now, to_probe, ips_removed, in_use_contacts);
                children
                    .1
                    .on_small_timer(now, to_probe, ips_removed, in_use_contacts);
            }
            return;
        }

        let Some(bin) = self.bin.as_mut() else {
            return;
        };
        if bin.contacts.is_empty() {
            return;
        }
        if self.next_small_timer > now {
            return;
        }
        self.next_small_timer = now + SMALL_TIMER_INTERVAL_SECS;

        bin.contacts.retain_mut(|c| {
            if c.contact_type >= CONTACT_TYPE_DEAD && c.expires_at > 0 && now >= c.expires_at {
                if in_use_contacts.get(&c.id).copied().unwrap_or(0) > 0 {
                    return true;
                }
                ips_removed.push(c.ip);
                return false;
            }
            if c.expires_at == 0 {
                c.expires_at = now;
            }
            true
        });

        if bin.contacts.is_empty() {
            return;
        }

        let Some(oldest) = bin.contacts.front() else {
            return;
        };
        if oldest.expires_at >= now || oldest.contact_type >= CONTACT_TYPE_DEAD {
            if let Some(c) = bin.contacts.pop_front() {
                bin.contacts.push_back(c);
            }
        } else {
            if let Some(front) = bin.contacts.front_mut() {
                front.checking_type();
            }
            if let Some(front) = bin.contacts.front() {
                to_probe.push(front.clone());
            }
        }
    }

    /// Remove dead contacts that are also stale or expired from all bins.
    /// Returns IPs removed.
    ///
    /// Staleness alone is not enough, as in eMule, which only drops a contact
    /// the small timer's probes have aged to dead: every contact goes stale
    /// across a sleep of an hour or two (both clocks here are wall time), and
    /// removing them all on the first tick after resume emptied the table
    /// before a single probe could run.
    fn remove_stale(
        &mut self,
        now: i64,
        max_age_secs: i64,
        ips_removed: &mut Vec<Ipv4Addr>,
    ) -> usize {
        if let Some(bin) = &mut self.bin {
            let before = bin.len();
            bin.contacts.retain(|c| {
                if c.is_dead()
                    && (dht_common::is_stale(now, c.last_seen, max_age_secs) || c.is_expired())
                {
                    ips_removed.push(c.ip);
                    false
                } else {
                    true
                }
            });
            before - bin.len()
        } else if let Some(children) = &mut self.children {
            children.0.remove_stale(now, max_age_secs, ips_removed)
                + children.1.remove_stale(now, max_age_secs, ips_removed)
        } else {
            0
        }
    }

    /// Remove dead+expired contacts from all bins. Returns IPs removed.
    /// Contacts referenced by active searches (`in_use_contacts`) are kept
    /// even if dead+expired, matching eMule's InUse protection.
    fn remove_dead(
        &mut self,
        now: i64,
        ips_removed: &mut Vec<Ipv4Addr>,
        in_use: &HashMap<KadId, u32>,
    ) -> usize {
        if let Some(bin) = &mut self.bin {
            let before = bin.len();
            bin.contacts.retain(|c| {
                if c.is_dead() && (c.expires_at == 0 || now >= c.expires_at) {
                    if in_use.get(&c.id).copied().unwrap_or(0) > 0 {
                        return true;
                    }
                    ips_removed.push(c.ip);
                    false
                } else {
                    true
                }
            });
            before - bin.len()
        } else if let Some(children) = &mut self.children {
            children.0.remove_dead(now, ips_removed, in_use)
                + children.1.remove_dead(now, ips_removed, in_use)
        } else {
            0
        }
    }

    /// Find the deepest leaf zone containing our own ID (always child[0] since
    /// our XOR distance to ourselves is zero). Returns its level.
    fn deepest_leaf_level(&self) -> u32 {
        if self.is_leaf() {
            return self.level;
        }
        if let Some(children) = &self.children {
            children.0.deepest_leaf_level()
        } else {
            self.level
        }
    }

    /// eMule EstimateCount helper: walk toward our own ID zone, stop 3 levels
    /// above the leaf, and return the contact count of that ancestor subtree.
    fn ancestor_contacts_at(&self, target_level: u32) -> u32 {
        if self.level >= target_level || self.is_leaf() {
            return self.get_num_contacts();
        }
        if let Some(children) = &self.children {
            children.0.ancestor_contacts_at(target_level)
        } else {
            self.get_num_contacts()
        }
    }

}

#[derive(Debug, PartialEq)]
enum AddResult {
    Added,
    Existing,
    Rejected,
    Failed,
}

/// In-place update for a contact already present in `bin`.
/// Returns `Some((old_ip, new_ip))` when the IP changed so the caller can
/// adjust global IP accounting via `track_ip_*`.
fn apply_existing_contact_update(
    bin: &mut RoutingBin,
    contact: KadContact,
    // Host-order external IP (`RoutingTable::external_ip`). A stored UDP key is
    // bound to our address, so the check below needs it to tell a stale binding
    // from a real conflict.
    external_ip: Option<u32>,
    global_ip_count: &HashMap<Ipv4Addr, u32>,
    global_subnet_count: &HashMap<u32, u32>,
) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let existing = bin.get_contact_mut(&contact.id)?;
    // eMule UDPKey sender verification: once a contact has a valid UDP key, an
    // update claiming its KadID must present the same key. Prevents contact
    // hijacking, since a claimant cannot produce the value without the original
    // peer's seed.
    //
    // Read both sides through `get_key_value(our_ip)`, as eMule does. A stored
    // key is the peer's key *for us* — it is derived from our address, so our
    // own public IP changing makes every stored key something the peer will
    // never send again. Evaluating a stale binding to 0 turns it into "no key
    // on record", which skips the guard and lets the contact refresh normally;
    // comparing raw values instead treated it as a permanent conflict and
    // locked out every keyed contact until it expired.
    //
    // Note this is deliberately *not* keyed on the peer's address: the value
    // does not depend on it, so a contact rebinding behind NAT keeps matching
    // and migrates through `change_contact_ip` below.
    if let Some(existing_key) = existing.udp_key.filter(|k| k.is_valid()) {
        let (stored_key_val, incoming_key_val) = match external_ip {
            Some(our_ip) => (
                existing_key.get_key_value(our_ip),
                contact.udp_key.map_or(0, |k| k.get_key_value(our_ip)),
            ),
            // With no confirmed public IP we cannot distinguish a stale binding
            // from a mismatch. Compare raw values so an unverifiable update is
            // refused: not knowing our address must not open the guard.
            None => (existing_key.key, contact.udp_key.map_or(0, |k| k.key)),
        };
        if stored_key_val != 0 && incoming_key_val != stored_key_val {
            tracing::debug!(
                "RT reject update for {}: UDPKey mismatch (sender key empty: {})",
                existing.id,
                incoming_key_val == 0,
            );
            return None;
        }
    }

    // eMule legacy Kad2 restriction: contacts with version >= 0.46c and
    // < 0.49a-beta that have already received a HELLO packet are limited
    // to timer-refresh-only updates (prevents value hijacking of legacy nodes).
    let is_legacy_kad2 =
        existing.version >= KADEMLIA_VERSION1_46C && existing.version < KADEMLIA_VERSION6_49ABETA;
    if is_legacy_kad2 && existing.received_hello {
        let same_values = existing.ip == contact.ip
            && existing.tcp_port == contact.tcp_port
            && existing.version == contact.version
            && existing.udp_port == contact.udp_port;
        if same_values {
            existing.update_type();
            let id = existing.id;
            bin.push_to_bottom(&id);
        }
        return None;
    }

    let old_ip = existing.ip;
    if old_ip != contact.ip
        && !bin.change_contact_ip(
            &contact.id,
            contact.ip,
            global_ip_count,
            global_subnet_count,
        )
    {
        return None;
    }
    let existing = bin.get_contact_mut(&contact.id)?;
    existing.udp_port = contact.udp_port;
    existing.tcp_port = contact.tcp_port;
    if contact.version >= existing.version {
        existing.version = contact.version;
    }
    if contact.verified && !existing.verified {
        existing.verified = true;
    }
    if contact.udp_key.is_some() {
        existing.udp_key = contact.udp_key;
    }
    existing.kad_options = contact.kad_options;
    if contact.received_hello {
        existing.received_hello = true;
    }
    existing.update_type();
    let new_ip = existing.ip;
    let id = existing.id;
    bin.push_to_bottom(&id);
    if old_ip != new_ip {
        Some((old_ip, new_ip))
    } else {
        None
    }
}

fn check_global_limits(
    ip: Ipv4Addr,
    global_ip_count: &HashMap<Ipv4Addr, u32>,
    global_subnet_count: &HashMap<u32, u32>,
) -> bool {
    check_global_limits_replacing(ip, None, global_ip_count, global_subnet_count)
}

/// Like [`check_global_limits`], but accounts for an IP that is about to leave
/// the table (e.g. `replace_unverified` victim). Without this, a verified
/// newcomer that shares the victim's IP (MAX_CONTACTS_IP = 1) or frees a
/// saturated /24 slot is rejected before the eviction can make room.
fn check_global_limits_replacing(
    ip: Ipv4Addr,
    victim_ip: Option<Ipv4Addr>,
    global_ip_count: &HashMap<Ipv4Addr, u32>,
    global_subnet_count: &HashMap<u32, u32>,
) -> bool {
    let mut ip_count = global_ip_count.get(&ip).copied().unwrap_or(0);
    if victim_ip == Some(ip) {
        ip_count = ip_count.saturating_sub(1);
    }
    if ip_count >= MAX_CONTACTS_IP {
        return false;
    }
    let snet = subnet_key(ip);
    let is_lan = ip_filter::is_lan_ip(ip);
    if !is_lan {
        let mut snet_count = global_subnet_count.get(&snet).copied().unwrap_or(0);
        if let Some(victim) = victim_ip {
            if !ip_filter::is_lan_ip(victim) && subnet_key(victim) == snet {
                snet_count = snet_count.saturating_sub(1);
            }
        }
        if snet_count >= MAX_CONTACTS_SUBNET {
            return false;
        }
    }
    true
}

fn collect_leaves_mut<'a>(z: &'a mut RoutingZone, out: &mut Vec<&'a mut RoutingZone>) {
    if z.is_leaf() {
        out.push(z);
        return;
    }
    if let Some(children) = &mut z.children {
        collect_leaves_mut(&mut children.0, out);
        collect_leaves_mut(&mut children.1, out);
    }
}

// ---------------------------------------------------------------------------
// RoutingTable -- public API wrapping the root RoutingZone
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct RoutingTable {
    root: RoutingZone,
    local_id: KadId,
    global_ip_count: HashMap<Ipv4Addr, u32>,
    global_subnet_count: HashMap<u32, u32>,
    /// The contact at each address, of which `MAX_CONTACTS_IP` allows one, so
    /// the flood limiter can ask about a datagram's source without a scan.
    contact_at_ip: HashMap<Ipv4Addr, KadId>,
    /// Our external IP in host-order u32 (for UDPKey sender verification).
    external_ip: Option<u32>,
    /// eMule `CKademlia::m_tBigTimer` — next time a zone may successfully fire RandomLookup.
    big_timer_global_deadline: i64,
    /// Next `event_order` for new leaves (splits / consolidates), like eMule `AddEvent` sequence.
    next_zone_event_order: u64,
    /// eMule InUse counter: contacts referenced by active searches should not
    /// be deleted from the routing table even if they go dead.
    in_use_contacts: HashMap<KadId, u32>,
    /// Private/LAN policy and the range-based IP filter shared with the network
    /// layer, in the form the Ember DHT's routing table also uses.
    ip_gate: dht_common::IpAdmissionGate,
}

impl RoutingTable {
    pub fn new(local_id: KadId, block_private_ips: bool) -> Self {
        let now = chrono::Utc::now().timestamp();
        RoutingTable {
            root: RoutingZone::new_leaf(0, KadId::from_u32(0), 0),
            local_id,
            global_ip_count: HashMap::new(),
            global_subnet_count: HashMap::new(),
            contact_at_ip: HashMap::new(),
            external_ip: None,
            big_timer_global_deadline: now,
            next_zone_event_order: 1,
            in_use_contacts: HashMap::new(),
            ip_gate: dht_common::IpAdmissionGate::new(block_private_ips),
        }
    }

    /// eMule `Kademlia::Start`: `m_tBigTimer = tNow`.
    pub fn reset_big_timer_global(&mut self, now: i64) {
        self.big_timer_global_deadline = now;
    }

    /// Set our external/public IP for UDPKey sender verification. `None` (no
    /// confirmed address) makes the guard fall back to comparing raw key values
    /// rather than treating every stored binding as stale.
    pub fn set_external_ip(&mut self, ip: Option<Ipv4Addr>) {
        self.external_ip = ip.map(u32::from);
    }

    /// Set the range-based IP filter for blocking contacts on insert.
    pub fn set_ip_filter(&mut self, filter: ip_filter::SharedIpFilter) {
        self.ip_gate.set_range_filter(filter);
    }

    /// Hot-update the private/LAN admission flag used by
    /// [`ip_filter::is_valid_contact_ip`]. When enabling the block, also
    /// evict contacts that no longer pass the IP policy (and any that the
    /// shared range snapshot now blocks).
    pub fn set_block_private_ips(&mut self, block_private: bool) {
        if self.ip_gate.set_block_private_ips(block_private) {
            self.evict_filtered_contacts();
        }
    }

    /// Drop contacts whose IP is rejected by the current private/bogus
    /// policy or by the shared `ipfilter.dat` snapshot. Used after
    /// filter reloads and when enabling private blocking at runtime.
    pub fn evict_filtered_contacts(&mut self) {
        let n = dht_common::evict_blocked_contacts(self);
        if n == 0 {
            return;
        }
        tracing::info!("KAD RT evicted {n} contact(s) blocked by IP filter policy");
    }

    /// Whether a live contact at `ip` has proven that address. One that has
    /// not is no evidence of anything: a single HELLO_REQ with a forged source
    /// puts it here.
    pub fn has_verified_contact_ip(&self, ip: Ipv4Addr) -> bool {
        self.contact_at_ip
            .get(&ip)
            .and_then(|id| self.get_contact(id))
            .is_some_and(|c| c.ip == ip && c.verified && !c.is_dead())
    }

    fn track_ip_add(&mut self, ip: Ipv4Addr, id: KadId) {
        self.contact_at_ip.insert(ip, id);
        let ip_count = self.global_ip_count.entry(ip).or_insert(0);
        *ip_count = ip_count.saturating_add(1);
        let subnet_count = self.global_subnet_count.entry(subnet_key(ip)).or_insert(0);
        *subnet_count = subnet_count.saturating_add(1);
    }

    fn track_ip_remove(&mut self, ip: Ipv4Addr) {
        if let Some(count) = self.global_ip_count.get_mut(&ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.global_ip_count.remove(&ip);
                self.contact_at_ip.remove(&ip);
            }
        }
        let snet = subnet_key(ip);
        if let Some(count) = self.global_subnet_count.get_mut(&snet) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.global_subnet_count.remove(&snet);
            }
        }
    }

    /// Insert or update a contact. Returns true if the contact was newly added.
    /// Matches eMule RoutingZone::Add / AddUnfiltered behavior.
    pub fn insert(&mut self, mut contact: KadContact) -> bool {
        if contact.kad_options & 0x01 != 0 {
            tracing::debug!("RT reject {}: UDP-firewalled contact", contact.id);
            return false;
        }
        if contact.id == KadId::zero() {
            tracing::debug!("RT reject: zero KadId");
            return false;
        }
        if contact.id == self.local_id {
            return false;
        }
        if !contact.is_kad2() {
            return false;
        }
        match self.ip_gate.admits(contact.ip) {
            dht_common::Admission::Allowed => {}
            dht_common::Admission::BlockedByPolicy => return false,
            dht_common::Admission::BlockedByRanges => {
                tracing::debug!(
                    "RT reject {}: IP {} blocked by range filter",
                    contact.id,
                    contact.ip
                );
                return false;
            }
            dht_common::Admission::FilterUnreadable => {
                tracing::warn!(
                    "IP filter lock poisoned, rejecting contact {} as a precaution",
                    contact.id
                );
                return false;
            }
        }
        // eMule `IsGoodIPPort` in `CRoutingZone::Add`.
        if contact.udp_port == 0 {
            tracing::debug!("RT reject {}: UDP port 0", contact.id);
            return false;
        }
        if contact.udp_port == 53 && contact.version <= KADEMLIA_VERSION5_48A {
            tracing::debug!(
                "Rejecting DNS port contact ({}) version {}",
                contact.ip,
                kad_version_name(contact.version)
            );
            return false;
        }

        // K1: keep the verified flag and contact_type consistent. A contact
        // flagged `verified=true` must not also be `CONTACT_TYPE_NEW`,
        // otherwise `get_closest_to` (max_type=2) would silently skip it
        // when answering KadReq and starve peers of fresh bootstrap data.
        // We promote to OPEN (type 2) — the weakest of the non-NEW types —
        // which is what eMule assumes for a contact that's been verified
        // at least once via bootstrap handshake.
        if contact.verified && contact.contact_type == CONTACT_TYPE_NEW {
            contact.contact_type = CONTACT_TYPE_OPEN;
        }

        let distance = self.local_id.xor_distance(&contact.id);

        // Check if contact already exists — handle update path.
        // K12: after a RoutingZone split the contact may live in a leaf that
        // no longer matches the XOR-distance fast path. `remove`/`get_contact`
        // already scan all leaves; insert must do the same or it falls through
        // to `root.add` and duplicates the KadId in another bin.
        let mut contact = Some(contact);
        {
            let contact_id = contact.as_ref().expect("contact present before update").id;
            let in_xor_bin = self
                .root
                .find_bin(&distance)
                .is_some_and(|bin| bin.get_contact(&contact_id).is_some());
            if in_xor_bin {
                if let Some(bin) = self.root.find_bin_mut(&distance) {
                    let ip_change = apply_existing_contact_update(
                        bin,
                        contact.take().expect("contact present for xor update"),
                        self.external_ip,
                        &self.global_ip_count,
                        &self.global_subnet_count,
                    );
                    if let Some((old_ip, new_ip)) = ip_change {
                        self.track_ip_remove(old_ip);
                        self.track_ip_add(new_ip, contact_id);
                    }
                    return false;
                }
                return false;
            }
            // K12 leaf scan: take contact only when a matching leaf is found.
            let leaf_match = {
                let mut leaves: Vec<&mut RoutingZone> = Vec::new();
                collect_leaves_mut(&mut self.root, &mut leaves);
                let mut matched = None;
                for zone in leaves {
                    if let Some(bin) = zone.bin.as_mut() {
                        if bin.get_contact(&contact_id).is_some() {
                            matched = Some(apply_existing_contact_update(
                                bin,
                                contact.take().expect("contact present for leaf update"),
                                self.external_ip,
                                &self.global_ip_count,
                                &self.global_subnet_count,
                            ));
                            break;
                        }
                    }
                }
                matched
            };
            if let Some(ip_change) = leaf_match {
                if let Some((old_ip, new_ip)) = ip_change {
                    self.track_ip_remove(old_ip);
                    self.track_ip_add(new_ip, contact_id);
                }
                return false;
            }
        }
        let mut contact = contact.expect("contact retained when not already present");

        let now = chrono::Utc::now().timestamp();
        if contact.created_at == 0 {
            contact.created_at = now;
        }
        // eMule gives a new contact no expiry and the small timer then stamps
        // it `tNow`, so the next pass over its zone probes it; a dead contact
        // must not wait out a full TTL before its first HELLO.
        if contact.expires_at == 0 {
            contact.expires_at = now;
        }

        let (contact_ip, contact_id) = (contact.ip, contact.id);
        let mut split_dropped = Vec::new();
        let result = self.root.add(
            contact,
            &self.local_id,
            &self.global_ip_count,
            &self.global_subnet_count,
            &mut self.next_zone_event_order,
            &mut split_dropped,
        );
        for ip in split_dropped {
            self.track_ip_remove(ip);
        }
        if result == AddResult::Added {
            self.track_ip_add(contact_ip, contact_id);
            true
        } else {
            false
        }
    }

    pub fn remove(&mut self, id: &KadId) -> bool {
        // K12: the XOR-distance fast path only works when the contact
        // lives in the zone that matches its current XOR distance from
        // `local_id`. After a RoutingZone split, an older contact can be
        // referenced by stale lookups whose computed distance no longer
        // matches the leaf bin where the contact was re-homed. We first
        // try the fast path, then fall back to scanning every leaf so
        // ghost contacts (e.g. from in-flight cleanup after a split) can
        // always be removed.
        let distance = self.local_id.xor_distance(id);
        if let Some(bin) = self.root.find_bin_mut(&distance) {
            if let Some(removed) = bin.remove_contact(id) {
                self.track_ip_remove(removed.ip);
                return true;
            }
        }
        let mut leaves: Vec<&mut RoutingZone> = Vec::new();
        collect_leaves_mut(&mut self.root, &mut leaves);
        for zone in leaves {
            if let Some(bin) = zone.bin.as_mut() {
                if let Some(removed) = bin.remove_contact(id) {
                    self.track_ip_remove(removed.ip);
                    return true;
                }
            }
        }
        false
    }

    /// Verify `id` only when its stored address is `sender_ip`. A valid
    /// receiver key proves the sender owns the IP it sent from, not the
    /// address of whatever contact id it claims.
    pub fn mark_verified_from(&mut self, id: &KadId, sender_ip: Ipv4Addr) -> bool {
        if self.get_contact(id).is_some_and(|c| c.ip == sender_ip) {
            self.mark_verified(id);
            true
        } else {
            false
        }
    }

    pub fn mark_verified(&mut self, id: &KadId) {
        let distance = self.local_id.xor_distance(id);
        if let Some(bin) = self.root.find_bin_mut(&distance) {
            if let Some(contact) = bin.get_contact_mut(id) {
                contact.verified = true;
                contact.update_type();
                return;
            }
        }
        // K12 fallback (see `remove`): after a zone split a contact can live in
        // a leaf that no longer matches its XOR-distance fast path. Without this
        // scan, HelloResAck verification would spuriously fail for such contacts
        // and they'd never be marked verified (so never usable for lookups).
        let mut leaves: Vec<&mut RoutingZone> = Vec::new();
        collect_leaves_mut(&mut self.root, &mut leaves);
        for zone in leaves {
            if let Some(bin) = zone.bin.as_mut() {
                if let Some(contact) = bin.get_contact_mut(id) {
                    contact.verified = true;
                    contact.update_type();
                    return;
                }
            }
        }
    }

    /// eMule GetClosestTo -- find contacts closest to target, filtered by type+verified.
    pub fn find_closest_verified_by_type(
        &self,
        target: &KadId,
        count: usize,
        max_type: u8,
    ) -> Vec<KadContact> {
        let distance = self.local_id.xor_distance(target);
        let mut result = BTreeMap::new();
        self.root
            .get_closest_to(max_type, target, &distance, count, true, &mut result);
        result.into_values().collect()
    }

    pub fn find_closest_verified(&self, target: &KadId, count: usize) -> Vec<KadContact> {
        self.find_closest_verified_by_type(target, count, CONTACT_TYPE_DEAD - 1)
    }

    pub fn find_closest_prefer_verified(&self, target: &KadId, count: usize) -> Vec<KadContact> {
        let mut verified = self.find_closest_verified(target, count);
        let t = *target;
        verified.sort_by(|a, b| {
            (a.is_udp_firewalled() as u8)
                .cmp(&(b.is_udp_firewalled() as u8))
                .then_with(|| t.xor_distance(&a.id).cmp(&t.xor_distance(&b.id)))
        });

        if verified.len() >= count {
            return verified;
        }

        // eMule GetClosestTo always requires IsIpVerified(). After cold start
        // (any verified contact exists), do not seed lookups with unverified
        // contacts — that lets BootstrapRes / KadRes poison become query
        // targets without Hello/UDP-key proof. Only while verified_len == 0
        // may we fall back to still-live unverified contacts.
        if self.verified_len() > 0 {
            return verified;
        }

        // Cold start: the verified pool didn't reach `count`; fill from
        // still-live unverified contacts. Explicitly filter out `is_dead()`
        // rows: `get_contacts_to_probe` and `remove_dead_contacts` prune
        // dead+expired contacts, but there's a window between a contact's
        // final `checking_type` failure (type=DEAD, expires_at set ~2 min
        // out) and the next cleanup pass where a dead-but-not-yet-expired
        // row still sits in the bin. Without this filter, a nearly-empty
        // verified pool would seed a fresh search with contacts that are
        // known to be unresponsive, guaranteeing one wasted round of probes.
        let remaining = count - verified.len();
        let verified_ids: HashSet<KadId> = verified.iter().map(|c| c.id).collect();
        let unverified_candidates = self.find_closest_any(target, count);
        let mut unverified: Vec<(KadId, KadContact)> = unverified_candidates
            .into_iter()
            .filter(|c| !c.verified && !c.is_dead() && !verified_ids.contains(&c.id))
            .map(|c| (target.xor_distance(&c.id), c))
            .collect();
        unverified.sort_by(|a, b| {
            a.1.is_udp_firewalled()
                .cmp(&b.1.is_udp_firewalled())
                .then_with(|| a.0.cmp(&b.0))
        });
        verified.extend(unverified.into_iter().take(remaining).map(|(_, c)| c));
        verified
    }

    fn find_closest_any(&self, target: &KadId, count: usize) -> Vec<KadContact> {
        let distance = self.local_id.xor_distance(target);
        let mut result = BTreeMap::new();
        self.root.get_closest_to(
            CONTACT_TYPE_DEAD - 1,
            target,
            &distance,
            count,
            false,
            &mut result,
        );
        result.into_values().collect()
    }

    /// Closest contacts to `target` by XOR distance.
    ///
    /// After cold start (`verified_len() > 0`), matches eMule `GetClosestTo`
    /// and returns verified contacts only. While the table has no verified
    /// contacts yet, falls back to any still-live contact so bootstrap can
    /// progress.
    ///
    /// Still excludes `is_dead()` contacts: without this, a search or
    /// bootstrap round gets seeded with contacts we already *know* are
    /// unresponsive (a prior `checking_type` probe failed), guaranteeing at
    /// least one wasted round-trip per dead contact and degrading lookup
    /// quality under churn.
    pub fn find_closest(&self, target: &KadId, count: usize) -> Vec<KadContact> {
        if self.verified_len() > 0 {
            self.find_closest_verified(target, count)
                .into_iter()
                .filter(|c| !c.is_dead())
                .collect()
        } else {
            self.find_closest_any(target, count)
                .into_iter()
                .filter(|c| !c.is_dead())
                .collect()
        }
    }

    /// Add a contact another node told us about (a KadRes or BootstrapRes
    /// list), leaving one we already have untouched, as eMule does with
    /// `bUpdate = false`. A list is hearsay: letting it update an existing
    /// entry let any node revive dead contacts, clear their options, or move
    /// them to a port of its choosing.
    pub fn insert_if_new(&mut self, contact: KadContact) -> bool {
        if self.get_contact(&contact.id).is_some() {
            return false;
        }
        self.insert(contact)
    }

    pub fn all_contacts(&self) -> impl Iterator<Item = &KadContact> {
        let mut out = Vec::new();
        self.root.collect_all_contacts(&mut out);
        out.into_iter()
    }

    pub fn len(&self) -> usize {
        self.root.get_num_contacts() as usize
    }

    /// Number of *verified* contacts in the table — those that completed the
    /// Kad2 handshake and are therefore eligible for lookups/publishes (only
    /// verified contacts are ever returned by `find_closest`). This is the
    /// meaningful measure of whether we can actually participate in the DHT,
    /// as opposed to `len()` which also counts unverified contacts learned
    /// from FindNode responses but not yet confirmed.
    pub fn verified_len(&self) -> usize {
        self.all_contacts().filter(|c| c.verified).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get_contact(&self, id: &KadId) -> Option<&KadContact> {
        let distance = self.local_id.xor_distance(id);
        if let Some(bin) = self.root.find_bin(&distance) {
            if let Some(c) = bin.get_contact(id) {
                return Some(c);
            }
        }
        // K12 fallback (see `remove`): a contact re-homed by a zone split may
        // not be reachable via the XOR-distance fast path. Scan all leaves so
        // lookups (publish-ack matching, is_acceptable_contact, etc.) don't
        // spuriously miss a contact that is still in the table.
        self.all_contacts().find(|c| c.id == *id)
    }

    pub fn get_contact_mut(&mut self, id: &KadId) -> Option<&mut KadContact> {
        let distance = self.local_id.xor_distance(id);
        // Two-phase to satisfy the borrow checker: probe the fast-path bin
        // immutably, and only take the mutable borrow on the return path.
        if self
            .root
            .find_bin(&distance)
            .is_some_and(|b| b.get_contact(id).is_some())
        {
            return self
                .root
                .find_bin_mut(&distance)
                .and_then(|b| b.get_contact_mut(id));
        }
        // K12 fallback (see `remove`): scan every leaf for a split-rehomed contact.
        let mut leaves: Vec<&mut RoutingZone> = Vec::new();
        collect_leaves_mut(&mut self.root, &mut leaves);
        for zone in leaves {
            if let Some(bin) = zone.bin.as_mut() {
                if let Some(contact) = bin.get_contact_mut(id) {
                    return Some(contact);
                }
            }
        }
        None
    }

    /// eMule GetBootstrapContacts -- TopDepth(LOG_BASE_EXPONENT).
    pub fn export_bootstrap_contacts(&self, max_count: usize) -> Vec<KadContact> {
        let mut result = Vec::new();
        self.root.top_depth(LOG_BASE_EXPONENT, &mut result);
        result.retain(|c| !c.is_dead());
        result.truncate(max_count);
        result
    }

    pub fn is_acceptable_contact(&self, contact: &KadContact) -> bool {
        if !contact.is_kad2() {
            return false;
        }
        if let Some(existing) = self.get_contact(&contact.id) {
            if existing.verified
                && (existing.ip != contact.ip || existing.udp_port != contact.udp_port)
            {
                return false;
            }
            return true;
        }
        check_global_limits(contact.ip, &self.global_ip_count, &self.global_subnet_count)
    }

    pub fn remove_stale(&mut self, max_age_secs: i64) -> usize {
        let now = chrono::Utc::now().timestamp();
        let mut ips_removed = Vec::new();
        let removed = self.root.remove_stale(now, max_age_secs, &mut ips_removed);
        for ip in ips_removed {
            self.track_ip_remove(ip);
        }
        if removed > 0 {
            let mut consolidate_dropped = Vec::new();
            self.root
                .consolidate(&mut self.next_zone_event_order, &mut consolidate_dropped);
            for ip in consolidate_dropped {
                self.track_ip_remove(ip);
            }
        }
        removed
    }

    pub fn remove_dead_contacts(&mut self) -> usize {
        let now = chrono::Utc::now().timestamp();
        let mut ips_removed = Vec::new();
        let removed = self
            .root
            .remove_dead(now, &mut ips_removed, &self.in_use_contacts);
        for ip in ips_removed {
            self.track_ip_remove(ip);
        }
        if removed > 0 {
            let mut consolidate_dropped = Vec::new();
            self.root
                .consolidate(&mut self.next_zone_event_order, &mut consolidate_dropped);
            for ip in consolidate_dropped {
                self.track_ip_remove(ip);
            }
        }
        removed
    }

    /// eMule `CKademlia::Process` big-timer section: at most one `RandomLookup` (FindNode)
    /// per call. Leaf iteration order follows `event_order` (eMule `m_mapEvents` pointer order).
    pub fn try_fire_big_timer(&mut self, now: i64, last_kad_contact: Option<i64>) -> Option<KadId> {
        let mut deadline = self.big_timer_global_deadline;
        let local_id = self.local_id;
        let mut fired: Option<KadId> = None;
        {
            let mut leaves: Vec<&mut RoutingZone> = Vec::new();
            collect_leaves_mut(&mut self.root, &mut leaves);
            leaves.sort_by_key(|z| z.event_order);
            for leaf in leaves {
                if let Some(t) =
                    leaf.try_big_timer_on_leaf(now, &local_id, last_kad_contact, &mut deadline)
                {
                    fired = Some(t);
                    break;
                }
            }
        }
        self.big_timer_global_deadline = deadline;
        fired
    }

    /// eMule OnSmallTimer -- returns contacts to probe with HELLO_REQ.
    pub fn get_contacts_to_probe(&mut self) -> Vec<KadContact> {
        let now = chrono::Utc::now().timestamp();
        let mut to_probe = Vec::new();
        let mut ips_removed = Vec::new();
        let in_use = self.in_use_contacts.clone();
        self.root
            .on_small_timer(now, &mut to_probe, &mut ips_removed, &in_use);
        for ip in ips_removed {
            self.track_ip_remove(ip);
        }
        to_probe
    }

    /// eMule Consolidate -- merge sparse sibling leaf zones.
    pub fn consolidate(&mut self) -> u32 {
        let mut consolidate_dropped = Vec::new();
        let count = self
            .root
            .consolidate(&mut self.next_zone_event_order, &mut consolidate_dropped);
        for ip in consolidate_dropped {
            self.track_ip_remove(ip);
        }
        count
    }

    // -- InUse tracking (eMule CContact::IncUse / DecUse / InUse) --

    /// Mark contact IDs as in-use by an active search. In-use contacts are
    /// not deleted from the routing table even if they go dead+expired.
    pub fn mark_contacts_in_use(&mut self, ids: &[KadId]) {
        for id in ids {
            *self.in_use_contacts.entry(*id).or_insert(0) += 1;
        }
    }

    /// Release in-use marks when a search completes.
    pub fn release_contacts_in_use(&mut self, ids: &[KadId]) {
        for id in ids {
            if let Some(count) = self.in_use_contacts.get_mut(id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.in_use_contacts.remove(id);
                }
            }
        }
    }

    // -- EstimateCount (eMule CRoutingZone::EstimateCount) --

    /// Estimate total number of Kademlia nodes in the network.
    /// Matches eMule CRoutingZone::EstimateCount: find the deepest leaf zone
    /// containing our own ID, go up 3 levels, measure density, and extrapolate.
    pub fn estimate_count(&self) -> u32 {
        let leaf_level = self.root.deepest_leaf_level();

        if leaf_level < KBASE as u32 {
            return (2.0f64.powi(leaf_level as i32) * K_BUCKET_SIZE as f64) as u32;
        }

        let ancestor_level = leaf_level.saturating_sub(3);
        let ancestor_contacts = self.root.ancestor_contacts_at(ancestor_level);

        let modify = ancestor_contacts as f64 / (K_BUCKET_SIZE as f64 * 2.0);
        (2.0f64.powi(leaf_level as i32 - 2) * K_BUCKET_SIZE as f64 * modify) as u32
    }
}

/// Zone-tree storage for the shared IP-policy sweep. `remove` is the right
/// eviction hook rather than a per-bin retain: it keeps the global IP/subnet
/// accounting consistent and falls back to a full leaf scan for a contact that
/// a split re-homed away from its XOR-distance fast path (see `remove`).
impl dht_common::PolicyEvictable for RoutingTable {
    type ContactId = KadId;

    fn ip_gate(&self) -> &dht_common::IpAdmissionGate {
        &self.ip_gate
    }

    fn resident_contacts(&self) -> Vec<(KadId, Option<Ipv4Addr>)> {
        self.all_contacts().map(|c| (c.id, Some(c.ip))).collect()
    }

    fn evict_contact(&mut self, id: &KadId) -> bool {
        self.remove(id)
    }
}

/// A stored contact UDP key is bound to *our* public address, so these cover
/// both halves of that: a binding from a previous address must not be mistaken
/// for a hijack attempt, and a current binding must still refuse a key it
/// doesn't match.
#[cfg(test)]
mod udp_key_guard_tests {
    use super::*;

    const OUR_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    const OUR_PREVIOUS_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);
    const PEER_KEY: u32 = 0x1234_5678;
    const OTHER_KEY: u32 = 0x8765_4321;

    fn keyed_contact(udp_key: Option<KadUDPKey>, tcp_port: u16) -> KadContact {
        let now = chrono::Utc::now().timestamp();
        KadContact {
            id: KadId([0x5A; 16]),
            ip: Ipv4Addr::new(1, 2, 3, 4),
            udp_port: 4672,
            tcp_port,
            version: KADEMLIA_VERSION9_50A,
            last_seen: now,
            verified: true,
            contact_type: CONTACT_TYPE_OPEN,
            udp_key,
            kad_options: 0,
            created_at: now,
            expires_at: 0,
            last_type_set: 0,
            received_hello: false,
        }
    }

    /// `tcp_port` is copied over unconditionally once the guard admits an
    /// update, which makes it a clean probe for "was this applied?" — the
    /// return value of `insert` cannot distinguish a refusal from an
    /// applied update that left the IP unchanged.
    fn tcp_port_after_update(
        stored: Option<KadUDPKey>,
        incoming: Option<KadUDPKey>,
        our_ip: Option<Ipv4Addr>,
    ) -> u16 {
        let mut table = RoutingTable::new(KadId([0xFF; 16]), false);
        table.set_external_ip(our_ip);
        assert!(
            table.insert(keyed_contact(stored, 4662)),
            "the initial contact must be accepted"
        );
        let update = keyed_contact(incoming, 4663);
        table.insert(update.clone());
        table
            .get_contact(&update.id)
            .expect("the contact must survive either outcome")
            .tcp_port
    }

    #[test]
    fn a_binding_from_our_previous_address_lets_the_contact_refresh() {
        assert_eq!(
            tcp_port_after_update(
                Some(KadUDPKey::received(PEER_KEY, u32::from(OUR_PREVIOUS_IP))),
                Some(KadUDPKey::received(OTHER_KEY, u32::from(OUR_IP))),
                Some(OUR_IP),
            ),
            4663,
            "a key bound to our old address is stale, not conflicting"
        );
    }

    /// After our address changes, a peer has no key we would recognise. It must
    /// still be able to refresh, or every keyed contact goes stale until expiry.
    #[test]
    fn a_stale_binding_accepts_a_peer_presenting_no_key() {
        assert_eq!(
            tcp_port_after_update(
                Some(KadUDPKey::received(PEER_KEY, u32::from(OUR_PREVIOUS_IP))),
                None,
                Some(OUR_IP),
            ),
            4663,
        );
    }

    #[test]
    fn a_current_binding_still_refuses_a_different_key() {
        assert_eq!(
            tcp_port_after_update(
                Some(KadUDPKey::received(PEER_KEY, u32::from(OUR_IP))),
                Some(KadUDPKey::received(OTHER_KEY, u32::from(OUR_IP))),
                Some(OUR_IP),
            ),
            4662,
            "a claimant without the peer's key must not retarget the entry"
        );
    }

    #[test]
    fn a_current_binding_still_refuses_an_absent_key() {
        assert_eq!(
            tcp_port_after_update(
                Some(KadUDPKey::received(PEER_KEY, u32::from(OUR_IP))),
                None,
                Some(OUR_IP),
            ),
            4662,
        );
    }

    #[test]
    fn a_matching_key_updates_the_contact() {
        assert_eq!(
            tcp_port_after_update(
                Some(KadUDPKey::received(PEER_KEY, u32::from(OUR_IP))),
                Some(KadUDPKey::received(PEER_KEY, u32::from(OUR_IP))),
                Some(OUR_IP),
            ),
            4663,
        );
    }

    /// Before any address is confirmed, staleness is indistinguishable from a
    /// mismatch, so the guard has to stay closed rather than fail open.
    #[test]
    fn an_unknown_external_ip_keeps_the_guard_closed() {
        assert_eq!(
            tcp_port_after_update(
                Some(KadUDPKey::received(PEER_KEY, u32::from(OUR_IP))),
                Some(KadUDPKey::received(OTHER_KEY, u32::from(OUR_IP))),
                None,
            ),
            4662,
        );
    }
}

#[cfg(test)]
mod find_closest_tests {
    use super::*;

    fn contact(id_byte: u8, ip_last_octet: u8) -> KadContact {
        let now = chrono::Utc::now().timestamp();
        KadContact {
            id: KadId([id_byte; 16]),
            ip: Ipv4Addr::new(1, 2, 3, ip_last_octet),
            udp_port: 4672,
            tcp_port: 4662,
            version: KADEMLIA_VERSION9_50A,
            last_seen: now,
            verified: true,
            contact_type: CONTACT_TYPE_OPEN,
            udp_key: None,
            kad_options: 0,
            created_at: now,
            expires_at: 0,
            last_type_set: 0,
            received_hello: false,
        }
    }

    #[test]
    fn a_contact_list_from_another_node_never_rewrites_a_known_contact() {
        let mut rt = RoutingTable::new(KadId([0xFF; 16]), false);
        let mut known = contact(0x01, 1);
        known.kad_options = 0x02;
        known.contact_type = CONTACT_TYPE_DEAD;
        assert!(rt.insert(known.clone()));

        let mut hearsay = contact(0x01, 1);
        hearsay.udp_port = 9999;
        hearsay.kad_options = 0;
        assert!(!rt.insert_if_new(hearsay), "already known: left alone");
        let kept = rt.get_contact(&known.id).expect("still there");
        assert_eq!(kept.udp_port, 4672, "not moved to the port the list named");
        assert_eq!(kept.kad_options, 0x02, "options not cleared");
        assert_eq!(kept.contact_type, CONTACT_TYPE_DEAD, "not revived");

        assert!(rt.insert_if_new(contact(0x02, 2)), "a new one is still added");
    }

    /// eMule `CRoutingZone::Add` refuses these through `IsGoodIPPort`: a
    /// contact we can never send to only takes a bin slot and an IP slot.
    #[test]
    fn a_contact_on_udp_port_zero_is_never_admitted() {
        let mut rt = RoutingTable::new(KadId([0xFF; 16]), false);
        let mut portless = contact(0x01, 1);
        portless.udp_port = 0;
        assert!(!rt.insert(portless.clone()));
        assert!(!rt.insert_if_new(portless));
        assert!(rt.is_empty());
        assert!(rt.global_ip_count.is_empty() && rt.contact_at_ip.is_empty());
    }

    /// One HELLO_REQ with a forged source adds a contact, so only one that
    /// proved its address, and still answers, vouches for that address.
    #[test]
    fn only_a_live_verified_contact_vouches_for_its_address() {
        let mut rt = RoutingTable::new(KadId([0xFF; 16]), false);
        let mut claimed = contact(0x01, 1);
        claimed.verified = false;
        assert!(rt.insert(claimed.clone()));
        assert!(!rt.has_verified_contact_ip(claimed.ip));

        assert!(rt.mark_verified_from(&claimed.id, claimed.ip));
        assert!(rt.has_verified_contact_ip(claimed.ip));
        assert!(!rt.has_verified_contact_ip(Ipv4Addr::new(1, 2, 3, 2)));

        // The same id from another address has that address to prove.
        let mut moved = claimed.clone();
        moved.ip = Ipv4Addr::new(1, 2, 3, 2);
        rt.insert(moved.clone());
        assert!(!rt.has_verified_contact_ip(claimed.ip), "it left this one");
        assert!(!rt.has_verified_contact_ip(moved.ip));
        rt.mark_verified(&moved.id);
        assert!(rt.has_verified_contact_ip(moved.ip));

        rt.get_contact_mut(&moved.id).unwrap().contact_type = CONTACT_TYPE_DEAD;
        assert!(!rt.has_verified_contact_ip(moved.ip));
        rt.remove(&moved.id);
        assert!(rt.contact_at_ip.is_empty());
    }

    /// eMule stamps a new contact's expiry with the time of the first small
    /// timer pass that sees it, so the pass after that sends it a HELLO
    /// rather than leaving a dead contact unprobed for a whole TTL.
    #[test]
    fn a_new_contact_is_probed_on_the_next_small_timer_pass() {
        let mut rt = RoutingTable::new(KadId([0xFF; 16]), false);
        let mut fresh = contact(0x01, 1);
        fresh.verified = false;
        fresh.contact_type = CONTACT_TYPE_NEW;
        assert!(rt.insert(fresh.clone()));

        let next_pass = chrono::Utc::now().timestamp() + SMALL_TIMER_INTERVAL_SECS;
        let mut to_probe = Vec::new();
        let mut removed = Vec::new();
        rt.root
            .on_small_timer(next_pass, &mut to_probe, &mut removed, &HashMap::new());
        assert_eq!(
            to_probe.iter().map(|c| c.id).collect::<Vec<_>>(),
            vec![fresh.id]
        );
        assert!(removed.is_empty());
    }

    /// Regression guard: `find_closest` seeds fresh FindNode/self-lookup
    /// searches and bootstrap sampling, so a contact already known dead
    /// (a prior `checking_type` probe maxed out) must never come back —
    /// returning it just guarantees a wasted round-trip on the very next
    /// probe, degrading lookup quality under churn.
    #[test]
    fn find_closest_excludes_dead_contacts() {
        let mut rt = RoutingTable::new(KadId([0xFF; 16]), false);

        let alive = contact(0x01, 1);
        assert!(rt.insert(alive.clone()), "live contact must be accepted");

        let mut dead = contact(0x02, 2);
        dead.contact_type = CONTACT_TYPE_DEAD;
        assert!(
            rt.insert(dead.clone()),
            "dead contact must still be insertable (as a live one that later died would be)"
        );

        let target = KadId([0x00; 16]);
        let closest = rt.find_closest(&target, 10);

        assert!(
            closest.iter().any(|c| c.id == alive.id),
            "the live contact must be returned"
        );
        assert!(
            !closest.iter().any(|c| c.id == dead.id),
            "a known-dead contact must never be returned by find_closest"
        );
    }

    /// Regression: after any verified contact exists, `find_closest` must not
    /// seed lookups with unverified contacts (eMule GetClosestTo / IsIpVerified).
    #[test]
    fn find_closest_verified_only_after_cold_start() {
        let mut rt = RoutingTable::new(KadId([0xFF; 16]), false);

        let mut verified = contact(0x01, 1);
        verified.verified = true;
        assert!(rt.insert(verified.clone()));

        let mut unverified = contact(0x02, 2);
        unverified.verified = false;
        assert!(rt.insert(unverified.clone()));

        let target = KadId([0x00; 16]);
        let closest = rt.find_closest(&target, 10);
        assert!(
            closest.iter().any(|c| c.id == verified.id),
            "verified contact must be returned"
        );
        assert!(
            !closest.iter().any(|c| c.id == unverified.id),
            "unverified contact must not seed lookups once verified_len > 0"
        );
    }

    #[test]
    fn find_closest_allows_unverified_during_cold_start() {
        let mut rt = RoutingTable::new(KadId([0xFF; 16]), false);

        let mut unverified = contact(0x02, 2);
        unverified.verified = false;
        assert!(rt.insert(unverified.clone()));
        assert_eq!(rt.verified_len(), 0);

        let target = KadId([0x00; 16]);
        let closest = rt.find_closest(&target, 10);
        assert!(
            closest.iter().any(|c| c.id == unverified.id),
            "cold start may seed from unverified contacts"
        );
    }

    #[test]
    fn kad_mark_verified_from_mismatched_ip_stays_unverified() {
        let mut rt = RoutingTable::new(KadId([0xFF; 16]), false);
        let mut victim = contact(0x03, 3);
        victim.verified = false;
        assert!(rt.insert(victim.clone()));

        let attacker_ip = Ipv4Addr::new(9, 9, 9, 9);
        assert!(!rt.mark_verified_from(&victim.id, attacker_ip));
        assert!(!rt.get_contact(&victim.id).unwrap().verified);
        assert_eq!(rt.verified_len(), 0);

        assert!(rt.mark_verified_from(&victim.id, victim.ip));
        assert!(rt.get_contact(&victim.id).unwrap().verified);
    }

    #[test]
    fn kad_mark_verified_from_unknown_contact_is_noop() {
        let mut rt = RoutingTable::new(KadId([0xFF; 16]), false);
        assert!(!rt.mark_verified_from(&KadId([0x04; 16]), Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(rt.len(), 0);
    }

    #[test]
    fn set_block_private_ips_evicts_existing_lan_contacts() {
        let mut rt = RoutingTable::new(KadId([0xFF; 16]), false);
        let now = chrono::Utc::now().timestamp();
        let mut lan = contact(0x10, 10);
        lan.ip = Ipv4Addr::new(192, 168, 1, 10);
        lan.created_at = now;
        lan.last_seen = now;
        assert!(
            rt.insert(lan.clone()),
            "LAN contact must insert while block_private is off"
        );
        assert!(rt.get_contact(&lan.id).is_some());

        let public = contact(0x11, 11);
        assert!(rt.insert(public.clone()));

        rt.set_block_private_ips(true);
        assert!(
            rt.get_contact(&lan.id).is_none(),
            "enabling block_private must evict LAN contacts"
        );
        assert!(
            rt.get_contact(&public.id).is_some(),
            "public contacts must survive private-block enable"
        );
        assert!(
            !rt.insert(lan),
            "LAN contact must be rejected after block_private is on"
        );
    }
}

/// The per-address and per-/24 counts are kept by hand on every path that adds,
/// moves or drops a contact (splits, consolidation and the verified-for-
/// unverified swap included), and admission reads them, so a drift silently
/// refuses honest contacts or retires eMule's limits.
#[cfg(test)]
mod invariant_tests {
    use super::*;
    use rand::Rng;

    /// Check the zone tree's shape and that every contact sits in the leaf its
    /// distance from us leads to, collecting the contacts as it goes.
    fn walk<'a>(
        zone: &'a RoutingZone,
        path: &mut Vec<usize>,
        local: &KadId,
        out: &mut Vec<&'a KadContact>,
    ) -> Option<String> {
        if zone.level as usize != path.len() {
            return Some(format!("a zone {} deep says it is at level {}", path.len(), zone.level));
        }
        match (&zone.bin, &zone.children) {
            (Some(bin), None) => {
                if bin.len() > K_BUCKET_SIZE {
                    return Some(format!("a bin at level {} holds {}", zone.level, bin.len()));
                }
                for c in &bin.contacts {
                    let distance = local.xor_distance(&c.id);
                    if let Some(level) = (0..path.len()).find(|&l| distance.get_bit_number(l as u32) != path[l]) {
                        return Some(format!("{} sits on the wrong side at level {level}", c.id));
                    }
                    out.push(c);
                }
                None
            }
            (None, Some(children)) => {
                for (side, child) in [(0, &children.0), (1, &children.1)] {
                    let mut index = zone.zone_index;
                    index.shift_left(1);
                    if side != 0 {
                        index.add_u32(1);
                    }
                    if child.zone_index != index {
                        return Some(format!("a child at level {} has the wrong zone index", child.level));
                    }
                    path.push(side);
                    let wrong = walk(child, path, local, out);
                    path.pop();
                    if wrong.is_some() {
                        return wrong;
                    }
                }
                None
            }
            _ => Some(format!("a zone at level {} is neither one leaf nor one branch", zone.level)),
        }
    }

    /// Everything the table holds true about itself, against a recount: the
    /// tree's shape and placement, nobody resident twice or resident at all
    /// when `insert` would refuse them, and the per-address and per-/24 counts
    /// equal to the residents and within eMule's limits.
    fn table_disagreement(rt: &RoutingTable) -> Option<String> {
        let mut contacts = Vec::new();
        if let Some(wrong) = walk(&rt.root, &mut Vec::new(), &rt.local_id, &mut contacts) {
            return Some(wrong);
        }
        let mut ids = HashSet::new();
        let mut by_ip: HashMap<Ipv4Addr, u32> = HashMap::new();
        let mut by_subnet: HashMap<u32, u32> = HashMap::new();
        for c in &contacts {
            if !ids.insert(c.id) {
                return Some(format!("{} is resident twice", c.id));
            }
            if c.id == KadId::zero() || c.id == rt.local_id {
                return Some(format!("{} is resident, which it never may be", c.id));
            }
            if c.is_udp_firewalled() || c.udp_port == 0 || !c.is_kad2() {
                return Some(format!("{} is resident although insert refuses it", c.id));
            }
            if rt.ip_gate.admits(c.ip) != dht_common::Admission::Allowed {
                return Some(format!("{} is resident at {}, which the IP policy refuses", c.id, c.ip));
            }
            *by_ip.entry(c.ip).or_default() += 1;
            *by_subnet.entry(subnet_key(c.ip)).or_default() += 1;
        }
        if by_ip != rt.global_ip_count {
            return Some("the per-address counts disagree with the residents".into());
        }
        let at_ip: HashMap<Ipv4Addr, KadId> = contacts.iter().map(|c| (c.ip, c.id)).collect();
        if at_ip != rt.contact_at_ip {
            return Some("the contact kept for an address is not the one there".into());
        }
        if by_subnet != rt.global_subnet_count {
            return Some("the per-/24 counts disagree with the residents".into());
        }
        if let Some((ip, n)) = by_ip.iter().find(|(_, n)| **n > MAX_CONTACTS_IP) {
            return Some(format!("{n} contacts share {ip}"));
        }
        let crowded = by_subnet
            .iter()
            .find(|(snet, n)| **n > MAX_CONTACTS_SUBNET && !ip_filter::is_lan_ip(Ipv4Addr::from(**snet)));
        if let Some((snet, n)) = crowded {
            return Some(format!("{n} contacts share the /24 of {}", Ipv4Addr::from(*snet)));
        }
        if rt.len() != contacts.len() {
            return Some(format!("{} counted, {} resident", rt.len(), contacts.len()));
        }
        None
    }

    /// Any sequence of what the table is asked to do keeps it true to itself
    /// (see `table_disagreement`), and a lookup answers exactly the nearest
    /// live contacts it may use, nearest first. Ids sit near ours so zones
    /// split deep, addresses come from a few /24s so the address and subnet
    /// limits bind, and each run ends emptying the table so zones merge again.
    #[test]
    fn kad_routing_table_invariants_hold() {
        let mut rng = crate::fuzz::rng(0x4B4D_7AB1);
        let our_ip = Ipv4Addr::new(203, 0, 113, 7);
        let mut deepest = 0;
        let mut merged = 0;
        for round in 0..crate::fuzz::rounds(30) {
            let local = KadId(rng.r#gen());
            let mut rt = RoutingTable::new(local, rng.gen_bool(0.5));
            for step in 0..400 {
                let now = chrono::Utc::now().timestamp();
                let mut distance = [0u8; 16];
                distance[0] = [0x80, 0x81, 0xC0, 0x40, 0x20, 0x10, 0x08, 0x01, 0x00][rng.gen_range(0..9)];
                distance[1] = rng.gen_range(0..40);
                let id = local.xor_distance(&KadId(distance));
                let ip = match rng.gen_range(0..10) {
                    0 => Ipv4Addr::new(192, 168, 1, rng.gen_range(1..30)),
                    1 => Ipv4Addr::new(0, 0, 0, rng.gen_range(1..4)),
                    _ => Ipv4Addr::new([80, 81, 82][rng.gen_range(0..3)], 1, rng.gen_range(0..3), rng.gen_range(1..30)),
                };
                let contact = KadContact {
                    id,
                    ip,
                    udp_port: [4672, 4672, 4673, 0, 53][rng.gen_range(0..5)],
                    tcp_port: 4662,
                    version: [
                        KADEMLIA_VERSION1_46C,
                        KADEMLIA_VERSION2_47A,
                        KADEMLIA_VERSION5_48A,
                        KADEMLIA_VERSION8_49B,
                        KADEMLIA_VERSION9_50A,
                        KADEMLIA_VERSION9_50A,
                    ][rng.gen_range(0..6)],
                    last_seen: now - rng.gen_range(0..7_200),
                    verified: rng.gen_bool(0.5),
                    contact_type: rng.gen_range(CONTACT_TYPE_ACTIVE..=CONTACT_TYPE_DEAD),
                    udp_key: rng
                        .gen_bool(0.2)
                        .then(|| KadUDPKey::received(rng.gen_range(1..4), u32::from(our_ip))),
                    kad_options: [0, 0, 0, 0x01, 0x02][rng.gen_range(0..5)],
                    created_at: [0, now, now - 4_000, now - 8_000][rng.gen_range(0..4)],
                    expires_at: [0, now - 1, now + 600][rng.gen_range(0..3)],
                    last_type_set: 0,
                    received_hello: rng.gen_bool(0.3),
                };
                // The last stretch of a run mostly removes, or the table only
                // ever fills and no zone is ever consolidated.
                let op = if step >= 250 && rng.gen_bool(0.5) { 7 } else { rng.gen_range(0..16) };
                match op {
                    0..=5 => {
                        rt.insert(contact);
                    }
                    6 => {
                        rt.insert_if_new(contact);
                    }
                    7 => {
                        let resident: Vec<KadId> = rt.all_contacts().map(|c| c.id).collect();
                        let gone = if resident.is_empty() || rng.gen_bool(0.3) {
                            id
                        } else {
                            resident[rng.gen_range(0..resident.len())]
                        };
                        rt.remove(&gone);
                    }
                    8 => rt.mark_verified(&id),
                    9 => {
                        rt.mark_verified_from(&id, ip);
                    }
                    10 => {
                        // What a run of unanswered probes leaves behind.
                        if let Some(c) = rt.get_contact_mut(&id) {
                            c.contact_type = CONTACT_TYPE_DEAD;
                            c.expires_at = now - 1;
                        }
                    }
                    11 => {
                        rt.remove_stale(rng.gen_range(0..7_200));
                    }
                    12 => {
                        rt.remove_dead_contacts();
                    }
                    13 => {
                        rt.get_contacts_to_probe();
                    }
                    14 => merged += rt.consolidate(),
                    _ => match rng.gen_range(0..4) {
                        0 => rt.set_block_private_ips(rng.gen_bool(0.5)),
                        1 => rt.set_external_ip(rng.gen_bool(0.5).then_some(our_ip)),
                        2 => rt.mark_contacts_in_use(&[id]),
                        _ => rt.release_contacts_in_use(&[id]),
                    },
                }
                if let Some(wrong) = table_disagreement(&rt) {
                    panic!("round {round}, step {step}: {wrong}");
                }
                deepest = deepest.max(rt.root.deepest_leaf_level());

                let target = KadId(rng.r#gen());
                let found: Vec<KadId> = rt
                    .find_closest(&target, K_BUCKET_SIZE)
                    .iter()
                    .map(|c| target.xor_distance(&c.id))
                    .collect();
                let verified_only = rt.verified_len() > 0;
                let mut expected: Vec<KadId> = rt
                    .all_contacts()
                    .filter(|c| !c.is_dead() && (c.verified || !verified_only))
                    .map(|c| target.xor_distance(&c.id))
                    .collect();
                expected.sort();
                expected.truncate(K_BUCKET_SIZE);
                assert_eq!(found, expected, "round {round}, step {step}: not the nearest live contacts, nearest first");
            }
        }
        assert!(deepest >= KBASE as u32, "no sequence split the zones near us deeper than {deepest}");
        assert!(merged > 0, "no sequence consolidated a zone");
    }
}
