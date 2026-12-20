//! Starting a browse of an eD2K peer: which way the request can reach it, and
//! hurrying the callback of one that is firewalled.
//!
//! The asking and the reading of the answers are `ed2k::source_browse`; this
//! is the part that needs the network task's own state to decide.

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::sync::Arc;

use tokio::sync::RwLock;

use crate::commands::errors::coded;
use crate::sharing::manager::TransferManager;
use crate::types::AppSettings;

use super::ed2k::source_browse::{self, BrowseRequest, DialContext, Failure, Route, Target};
use super::ed2k::sources::SourceManager;
use super::state::NetworkState;

pub(super) struct SourceBrowseArgs {
    pub transfer_id: Option<String>,
    pub ip: String,
    pub port: u16,
    pub user_hash: Option<[u8; 16]>,
    pub awaiting_callback: bool,
    pub request_id: String,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn start_source_browse(
    state: &mut NetworkState,
    settings: &AppSettings,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    banned_ips: &super::ed2k::upload::SharedBannedIps,
    app_handle: &crate::host::AppHandle,
    ember_hash: [u8; 16],
    args: SourceBrowseArgs,
) -> Result<(), String> {
    let file_hash = match args.transfer_id.as_deref() {
        Some(tid) => Some(
            transfer_manager
                .read()
                .await
                .get_transfer(tid)
                .and_then(|t| super::publishing::parse_ed2k_hash16(&t.file_hash))
                .ok_or_else(|| {
                    coded("source_browse_unavailable", "This download is no longer running.")
                })?,
        ),
        None => None,
    };
    let row_ip = if args.ip.is_empty() {
        Ipv4Addr::UNSPECIFIED
    } else {
        args.ip
            .parse::<Ipv4Addr>()
            .map_err(|_| coded("source_browse_invalid", "Invalid browse request"))?
    };

    let user_hash = match args.user_hash.filter(|h| *h != [0u8; 16]) {
        Some(hash) => Some(hash),
        None => source_browse::known_peer(None, row_ip, args.port)
            .map(|(hash, _)| hash)
            .or(if row_ip.octets()[0] == 0 {
                None
            } else {
                source_manager.read().await.get_user_hash_by_addr(row_ip, args.port)
            }),
    };
    let known = source_browse::known_peer(user_hash, row_ip, args.port).map(|(_, peer)| peer);
    if known.is_some_and(|peer| peer.view_shared_files == Some(false)) {
        return Err(Failure::Disabled.coded());
    }

    let ip = if row_ip.octets()[0] != 0 {
        row_ip
    } else {
        known.map(|peer| peer.ip).unwrap_or(Ipv4Addr::UNSPECIFIED)
    };
    if ip.octets()[0] == 0 && user_hash.is_none() {
        return Err(coded("source_browse_invalid", "Invalid browse request"));
    }
    if ip.octets()[0] != 0 {
        let filtered = state
            .shared_ip_filter
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_blocked(ip);
        let banned = banned_ips.read().unwrap_or_else(|e| e.into_inner()).contains(&ip);
        if filtered || banned {
            return Err(coded(
                "source_browse_blocked",
                "This user's address is blocked by your IP filter or ban list.",
            ));
        }
    }

    let firewalled = match known {
        Some(peer) => !peer.high_id,
        None => {
            args.awaiting_callback
                || args
                    .transfer_id
                    .as_deref()
                    .and_then(|tid| state.per_file_sources.get(tid))
                    .is_some_and(|pfs| pfs.source_is_firewalled(row_ip, args.port, user_hash))
        }
    };
    let target = Target {
        ip,
        port: known
            .map(|peer| peer.listen_port)
            .filter(|port| *port != 0)
            .unwrap_or(args.port),
        user_hash,
        allow_nat_change: firewalled || args.awaiting_callback,
    };

    let route = if !firewalled && ip.octets()[0] != 0 && target.port != 0 {
        let sm_opts = source_manager
            .read()
            .await
            .get_connect_options_by_addr(ip, target.port)
            .unwrap_or(0);
        let connect_options = sm_opts | known.map(|p| p.connect_options).unwrap_or(0);
        Route::Direct {
            addr: SocketAddrV4::new(ip, target.port),
            connect_options,
        }
    } else {
        let connected = source_browse::connected(&target);
        let startable_pending: std::collections::HashSet<String> = {
            let mgr = transfer_manager.read().await;
            state
                .pending_downloads
                .iter()
                .filter(|(tid, pd)| {
                    !pd.control.is_paused()
                        && !pd.control.is_cancelled()
                        && super::downloads::may_start_download_worker(&mgr, tid)
                })
                .map(|(tid, _)| tid.clone())
                .collect()
        };
        let active_tids = &state.active_source_senders;
        let hurried_buddy = if connected {
            false
        } else if let Some(tid) = args.transfer_id.as_deref() {
            (active_tids.contains_key(tid) || startable_pending.contains(tid))
                && state
                    .per_file_sources
                    .get_mut(tid)
                    .is_some_and(|pfs| pfs.hurry_callback(row_ip, args.port, user_hash))
        } else {
            state
                .per_file_sources
                .iter_mut()
                .filter(|(tid, _)| {
                    active_tids.contains_key(*tid) || startable_pending.contains(*tid)
                })
                .any(|(_, pfs)| pfs.hurry_callback(row_ip, args.port, user_hash))
        };
        let current_server = state
            .server_addr
            .filter(|_| state.server_connected && !state.low_id)
            .and_then(|addr| match addr.ip() {
                IpAddr::V4(v4) => Some((u32::from_le_bytes(v4.octets()), addr.port())),
                IpAddr::V6(_) => None,
            });
        let hurried_server = if connected {
            false
        } else if let (Some((srv_ip, srv_port)), Some(hash)) = (current_server, user_hash) {
            match file_hash {
                Some(fh) => {
                    let is_live = args.transfer_id.as_deref().is_some_and(|tid| {
                        active_tids.contains_key(tid) || startable_pending.contains(tid)
                    });
                    is_live
                        && source_manager
                            .write()
                            .await
                            .hurry_lowid_callback(&fh, hash, srv_ip, srv_port)
                }
                None => {
                    let active_files: Vec<[u8; 16]> = {
                        let mgr = transfer_manager.read().await;
                        active_tids
                            .keys()
                            .chain(startable_pending.iter())
                            .filter_map(|tid| {
                                mgr.get_transfer(tid)
                                    .and_then(|t| super::publishing::parse_ed2k_hash16(&t.file_hash))
                            })
                            .collect()
                    };
                    source_manager
                        .write()
                        .await
                        .hurry_lowid_callback_any(&active_files, hash, srv_ip, srv_port)
                }
            }
        } else {
            false
        };
        let awaiting_live = args.awaiting_callback && !state.low_id;
        if !(connected || hurried_buddy || hurried_server || awaiting_live) {
            return Err(if state.low_id {
                coded(
                    "source_browse_both_firewalled",
                    "You and this user are both behind firewalls, so neither of you can connect to the other.",
                )
            } else {
                coded(
                    "source_browse_no_route",
                    "Ember can't reach this user yet. Try again once it has connected to them.",
                )
            });
        }
        Route::Callback
    };

    source_browse::start(
        BrowseRequest {
            request_id: args.request_id,
            target,
            route,
            dial: DialContext {
                user_hash: state.user_hash,
                nickname: settings.nickname.clone(),
                tcp_port: super::nat_mapping::advertised_tcp_port(state),
                udp_port: super::nat_mapping::advertised_udp_port(state),
                obfuscation: settings.obfuscation_enabled,
                server_addr: state.server_addr.filter(|_| state.server_connected),
                ember_hash,
            },
        },
        app_handle.clone(),
        transfer_manager.clone(),
    )
}
