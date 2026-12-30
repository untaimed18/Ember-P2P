//! The 60 s publish tick: Ember DHT source and keyword publishing, Ember's
//! publish heartbeat, and KAD publish diagnostics.

use super::*;

pub(in crate::network) async fn on_publish_tick(
    udp_socket: &Arc<UdpSocket>,
    state: &mut NetworkState,
    local_index: &Arc<RwLock<LocalIndex>>,
    settings: &AppSettings,
    known_files: &mut KnownFileList,
) {
    resync_ember_publish_schedule(state);

    // Ember DHT source publishing (slice 9) runs independently of
    // KAD connectivity, so it must come before the KAD-status gate
    // and the KAD-routing-table check below: it works on a
    // KAD-less network as long as the Ember routing table is warm.
    maybe_publish_ember_sources(
        udp_socket,
        state,
        settings,
        local_index,
        known_files,
    )
    .await;

    // Ember DHT keyword publishing (slice 8), same independence
    // from KAD connectivity as source publishing above.
    maybe_publish_ember_keywords(
        udp_socket,
        state,
        settings,
        local_index,
        known_files,
    )
    .await;

    // Ember's own publish heartbeat. Every other publish line in
    // the log comes from KAD, so without this there was no way to
    // tell a tick that delivered its records from one that dropped
    // them — which for a long time was most of them.
    if settings.ember_native_enabled {
        let (contacts, verified) = ember_dht_ui_contact_counts(state);
        let queued = state.ember_batch_publish.queued_count;
        let in_flight = state.ember_batch_publish.in_flight.len();
        let unplaced = state.ember_publish_unplaced.len();
        let pass = state.ember_publish_pass;
        let acked_at_last_beat = state.ember_publish_beat_acked;
        let failed_at_last_beat = state.ember_publish_beat_failed;
        state.ember_publish_beat_acked =
            state.ember_diagnostics.ember_dht_stores_acked;
        state.ember_publish_beat_failed =
            state.ember_diagnostics.ember_dht_stores_failed;
        // An empty overlay short-circuits both publishers before
        // they count what is due, so the usual stats would print
        // a row of zeros that reads as "nothing to publish" when
        // the truth is "nowhere to publish it". Name that instead,
        // and never fall silent: a tick that does nothing is the
        // one worth reading. Session peers the public table
        // refused count here the same way the publishers do.
        //
        // Unverified leads count as overlay contacts (bootstrap
        // still needs them) but not as STORE targets. Flooding
        // them used to log selected=82 / failed=102 against a
        // single seed that never completed a Noise handshake.
        let publishable = ember_publishable_peer_count(state);
        let (lookups_waiting, oldest_wait) = ember_publish_lookup_waits(state);
        let table_is_network = if ember_table_is_network(state) { "yes" } else { "no" };
        let (lookups_beyond, lookups_sampled) =
            state.ember_table_coverage.recent_counts(chrono::Utc::now().timestamp());
        let pace = ember_publish_pace(state);
        let budgets_known = state.ember_dht.store_budgets_known();
        let failed = state
            .ember_diagnostics
            .ember_dht_stores_failed
            .saturating_sub(failed_at_last_beat);
        if contacts == 0 {
            info!(
                "Ember publish cycle: idle, Ember overlay is empty so there is \
                 nobody to publish to — queued={queued}, in-flight={in_flight}, \
                 awaiting placement={unplaced}"
            );
        } else if publishable == 0 {
            info!(
                "Ember publish cycle: idle, holding STOREs until a verified peer \
                 answers — contacts={contacts} ({verified} verified), \
                 queued={queued}, in-flight={in_flight}, \
                 awaiting placement={unplaced}"
            );
        } else {
            info!(
                "Ember publish cycle: contacts={contacts} ({verified} verified), \
                 pace={pace}/min per storer ({budgets_known} advertise a budget), \
                 due={}, selected={}, awaiting lookup={}, awaiting placement={unplaced}, \
                 lookups waiting={lookups_waiting} (oldest {oldest_wait}s), \
                 table is the network={table_is_network} ({lookups_beyond} of \
                 {lookups_sampled} recent lookups found nodes it lacked), \
                 left out over capacity={}, refused as full={} ({} storer/key refusals held), \
                 queued={queued}, in-flight={in_flight}, sent={} in {} frame(s), \
                 behind handshake={} in {} frame(s), held over={}, dropped={}, re-armed={}, \
                 batches answered={} unanswered={} (unanswered of sent: own records {}, \
                 replicated whole {}, replicated on request {}; offers {}), \
                 replication offered={} ({} wanted), buddies relaying={}, \
                 acked={} of {} total, failed={failed} of {} total \
                 (our records: {}; replicated: {}; room and feed records: {} \
                 unanswered or refused of sent; in unanswered batches: {})",
                pass.due,
                pass.selected,
                pass.awaiting_lookup,
                pass.left_out,
                pass.refused_full,
                state.ember_storer_refusals.len(),
                pass.flush.records_sent,
                pass.flush.frames_sent,
                pass.flush.records_behind_handshake,
                pass.flush.frames_behind_handshake,
                pass.flush.records_carried,
                pass.flush.records_dropped,
                pass.flush.records_rearmed,
                pass.batches().answered,
                pass.batches().unanswered,
                pass.own_batches,
                pass.replicated_whole,
                pass.replicated_asked,
                pass.offers,
                pass.offered,
                pass.offer_wanted,
                state.ember_named_source_buddies.len(),
                // Every other field on this line is per-cycle
                // (`ember_publish_pass` is reset just below), but
                // these two counters are session totals, so a cycle
                // that acked nothing read as though it had acked
                // thousands. Report the delta and keep the total.
                state
                    .ember_diagnostics
                    .ember_dht_stores_acked
                    .saturating_sub(acked_at_last_beat),
                state.ember_diagnostics.ember_dht_stores_acked,
                state.ember_diagnostics.ember_dht_stores_failed,
                // Copies, not files: a file is published once one storer has
                // each of its records.
                pass.own_stores,
                pass.replicated_stores,
                pass.single_stores,
                pass.lost_in_batches(failed as usize),
            );
        }
        state.ember_publish_pass = EmberPublishPassStats::default();

        // The storer's side of the same minute. The "Ember DHT cycle" line
        // carries the republish schedule; this one says what the store holds
        // for others and what reached it, so a node taking no records can be
        // told from one refusing them.
        let now = ember_store_beat(state);
        let beat = now.delta(state.ember_store_beat);
        state.ember_store_beat = now;
        let (keys, records) = state.ember_dht.store_stats();
        let (foreign_keys, foreign_records) = state.ember_dht.foreign_store_stats();
        let (store_bytes, store_byte_limit) = state.ember_dht.store_byte_usage();
        let mib = |bytes: usize| bytes as f64 / (1024.0 * 1024.0);
        let replication = if ember_storer_republish_paused(state) {
            "paused (small network)".to_string()
        } else {
            format!("backlog={}", ember_republish_backlog(state))
        };
        info!(
            "Ember store cycle: holding {foreign_records} record(s) for others under \
             {foreign_keys} key(s) ({records} under {keys} in all), \
             space={:.1} of {:.0} MiB, accepted={} of {} total, \
             refused={} (not closest {}, full {}, share {}, older copy {}, invalid {}) of {} total, \
             lookups answered={} ({} found) of {} total, republished={} of {} total, \
             replication {replication}",
            mib(store_bytes),
            mib(store_byte_limit),
            beat.accepted,
            now.accepted,
            beat.refused(),
            beat.refused_not_closest,
            beat.refused_full,
            beat.refused_share,
            beat.refused_older,
            beat.refused_invalid,
            now.refused(),
            beat.lookups,
            beat.hits,
            now.lookups,
            beat.republished,
            now.republished,
        );
    }

    // KAD publish diagnostics only. Presence heartbeat lives on
    // `bootstrap_timer`.
    if state.routing_table.is_empty() {
        debug!("Skipping publish cycle: the KAD routing table is empty");
    } else {
    let total_files = state.publish_manager.file_count();
    let needing_source = state.publish_manager.files_needing_source_publish().len();
    let needing_keyword = state.publish_manager.keywords_needing_publish_count();
    info!(
        "Publish cycle: {total_files} files registered, {needing_source} need source publish, \
         {needing_keyword} keyword targets need publish, {} confirmed, {} outstanding pending ack, \
         PublishRes plain_seen={} obf_decoded={}/{} wire={} received={} unmatched={}, \
         firewalled={}, routing_table={}",
        state.publish_confirmed,
        state.publish_pending.len(),
        state.publish_res_plain_seen,
        state.publish_res_obf_decoded,
        state.obf_decoded_total,
        state.publish_res_wire,
        state.publish_res_received,
        state.publish_res_unmatched,
        state.publish_manager.firewalled,
        state.routing_table.len(),
    );
    } // end routing-table guard: publish diagnostics only

    // Rendezvous presence heartbeat lives on `bootstrap_timer`
    // (10s) so it actually honours `PRESENCE_HEARTBEAT_SECS`.
    // Punch polling was split onto `punch_poll_timer` for the
    // same reason: this 60s arm quantized both past their TTLs.

}
