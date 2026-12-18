/*
 *
 * Copyright (c) 2024 SearchLight Ltd, New Zealand.
 * All rights reserved.
 *
 * This file is part of OpenLI.
 *
 * This code has been developed by the University of Waikato WAND
 * research group. For further information please see http://www.wand.net.nz/
 *
 * OpenLI is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * OpenLI is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 *
 */


#include <errno.h>
#include <pthread.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <libtrace_parallel.h>
#include <assert.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/timerfd.h>

#include "etsili_core.h"
#include "collector.h"
#include "collector_sync.h"
#include "collector_publish.h"
#include "configparser_collector.h"
#include "logger.h"
#include "intercept.h"
#include "netcomms.h"
#include "util.h"
#include "ipmmiri.h"
#include "umtsiri.h"
#include "ipiri.h"
#include "collector_util.h"
#include "collector_integrity_check.h"

collector_sync_t *init_sync_data(collector_global_t *glob) {

    int zero = 0, hwm = 2000;
	collector_sync_t *sync = (collector_sync_t *)
			malloc(sizeof(collector_sync_t));

    sync->glob = &(glob->syncip);
    sync->parent_global = glob;
    sync->allusers = NULL;
    sync->x2x3_queues = NULL;
    sync->ipintercepts = NULL;
    sync->knownvoips = NULL;
    sync->userintercepts = NULL;
    sync->coreservers = NULL;
    sync->defaultradiususers = NULL;
    sync->unavailable_udpsinks = NULL;
    sync->instruct_fd = -1;
    sync->instruct_fail = 0;
    sync->instruct_log = 1;
    sync->instruct_events = ZMQ_POLLIN | ZMQ_POLLOUT;
    sync->hellosreceived = 0;

    sync->outgoing = NULL;
    sync->incoming = NULL;
    sync->info = &(glob->sharedinfo);
    sync->info_mutex = &(glob->config_mutex);
    sync->sipconfig = &(glob->sipconfig);
    sync->sipconfig_mutex = &(glob->sipconfig_mutex);
    sync->rmqconfig = &(glob->RMQ_conf);
    sync->glob_xinputs = &(glob->x_inputs);
    sync->xinput_mutex = &(glob->x_input_mutex);
    sync->sip_call_state = &(glob->sip_call_state);
    sync->sip_call_state_mutex = &(glob->sip_call_state_mutex);

    sync->digest_config = &(glob->digest_config);
    sync->digest_config_mutex = &(glob->digestconfig_mutex);

    sync->liid_agency_map = &(glob->liid_to_agency);
    sync->liid_agency_mutex = &(glob->liid_agency_mutex);

    sync->upcoming_intercept_events = NULL;
    sync->upcomingtimerfd = -1;

    sync->radiusplugin = init_access_plugin(ACCESS_RADIUS);
    sync->freegenerics = glob->syncgenericfreelist;
    sync->activeips = NULL;

    sync->pubsockcount = glob->seqtracker_threads;
    sync->forwardcount = glob->forwarding_threads;
    sync->emailcount = glob->email_threads;
    sync->sipcount = glob->sip_threads;
    sync->gtpcount = glob->gtp_threads;
    sync->sctpcount = glob->sctp_threads;

    sync->zmq_pubsocks = calloc(sync->pubsockcount, sizeof(void *));
    sync->zmq_fwdctrlsocks = calloc(sync->forwardcount, sizeof(void *));
    sync->zmq_emailsocks = calloc(sync->emailcount, sizeof(void *));
    sync->zmq_gtpsocks = calloc(sync->gtpcount, sizeof(void *));
    sync->zmq_sctpsocks = calloc(sync->sctpcount, sizeof(void *));
    sync->zmq_sipsocks = calloc(sync->sipcount, sizeof(void *));

    sync->ctx = glob->sslconf.ctx;
    sync->ssl = NULL;

    sync->zmq_packet_return = zmq_socket(glob->zmq_ctxt, ZMQ_PUSH);
    if (zmq_bind(sync->zmq_packet_return, PACKET_RETURN_ZMQ) < 0) {
        logger(LOG_INFO, "OpenLI: colsync thread was unable to connect to packet return ZMQ: %s", strerror(errno));
        zmq_close(sync->zmq_packet_return);
        sync->zmq_packet_return = NULL;
    } else if (zmq_setsockopt(sync->zmq_packet_return, ZMQ_LINGER, &zero,
            sizeof(zero)) != 0) {
        logger(LOG_INFO, "OpenLI: colsync thread was unable to set linger for packet return ZMQ: %s", strerror(errno));
        zmq_close(sync->zmq_packet_return);
        sync->zmq_packet_return = NULL;
    } else if (zmq_setsockopt(sync->zmq_packet_return, ZMQ_SNDHWM, &hwm,
            sizeof(hwm)) != 0) {
        logger(LOG_INFO, "OpenLI: colsync thread was unable to set HWM for packet return ZMQ: %s", strerror(errno));
        zmq_close(sync->zmq_packet_return);
        sync->zmq_packet_return = NULL;
    }

    sync->zmq_colsock = zmq_socket(glob->zmq_ctxt, ZMQ_PULL);
    if (zmq_bind(sync->zmq_colsock, "inproc://openli-ipsync") != 0) {
        logger(LOG_INFO, "OpenLI: colsync thread unable to bind to zmq socket for collector updates: %s",
                strerror(errno));
        zmq_close(sync->zmq_colsock);
        sync->zmq_colsock = NULL;
    }

    init_zmq_socket_array(sync->zmq_fwdctrlsocks, sync->forwardcount,
            "inproc://openliforwardercontrol_sync", glob->zmq_ctxt, -1);

    init_zmq_socket_array(sync->zmq_emailsocks, sync->emailcount,
            "inproc://openliemailcontrol_sync", glob->zmq_ctxt, -1);

    init_zmq_socket_array(sync->zmq_gtpsocks, sync->gtpcount,
            "inproc://openliGTPcontrol_sync", glob->zmq_ctxt, -1);

    init_zmq_socket_array(sync->zmq_sctpsocks, sync->sctpcount,
            "inproc://openliSCTPcontrol_sync", glob->zmq_ctxt, -1);

    init_zmq_socket_array(sync->zmq_sipsocks, sync->sipcount,
            "inproc://openlisipcontrol_sync", glob->zmq_ctxt, -1);

    init_zmq_socket_array(sync->zmq_pubsocks, sync->pubsockcount,
            "inproc://openlipub", glob->zmq_ctxt, -1);

    return sync;

}

#define HALT_THREADS(socks, count) \
    pthread_mutex_lock(&(haltinfo.mutex)); \
    haltinfo.halted = 0; \
    send_halt_message_to_zmq_socket_array(socks, count, &haltinfo); \
    \
    while (count > 0 && haltinfo.halted < count) { \
        struct timespec ts; \
        clock_gettime(CLOCK_REALTIME, &ts); \
        ts.tv_sec += 2; \
        if (pthread_cond_timedwait(&(haltinfo.cond), \
                    &(haltinfo.mutex), &ts) != 0) { \
            break; \
        } \
    } \
    pthread_mutex_unlock(&(haltinfo.mutex));

void destroy_colsync_udp_sink(colsync_udp_sink_t *sink) {
    if (sink->zmq_control) {
        zmq_close(sink->zmq_control);
    }
    if (sink->identifier) {
        free(sink->identifier);
    }
    if (sink->listenaddr) {
        free(sink->listenaddr);
    }
    if (sink->listenport) {
        free(sink->listenport);
    }
    if (sink->attached_liid) {
        free(sink->attached_liid);
    }
    if (sink->attached_authcc) {
        free(sink->attached_authcc);
    }
    if (sink->key) {
        free(sink->key);
    }
    if (sink->sourcehost) {
        free(sink->sourcehost);
    }
    if (sink->sourceport) {
        free(sink->sourceport);
    }
    free(sink);
}

static void purge_unused_udpsink_mappings(collector_sync_t *sync) {

    saved_udpsink_mapping_t *remmap, *tmp;
    HASH_ITER(hh, sync->unavailable_udpsinks, remmap, tmp) {
        HASH_DELETE(hh, sync->unavailable_udpsinks, remmap);
        clean_intercept_udp_sink(remmap->config);
        free(remmap->config);
        free(remmap->key);
        free(remmap);
    }
}

void clean_sync_data(collector_sync_t *sync) {

    int zero=0;
    int haltattempts = 0;
    ip_to_session_t *iter, *tmp;
    default_radius_user_t *raditer, *radtmp;
    halt_info_t haltinfo;
    x_input_sync_t *xpush, *xtmp;
    colsync_udp_sink_t *sink, *tmpsink;

    if (sync->instruct_fd != -1) {
	    close(sync->instruct_fd);
	    sync->instruct_fd = -1;
    }

    HASH_ITER(hh, sync->activeips, iter, tmp) {
        HASH_DELETE(hh, sync->activeips, iter);
        free(iter->session);
        free(iter->owner);
        free(iter);
    }

    HASH_ITER(hh, sync->defaultradiususers, raditer, radtmp) {
        HASH_DELETE(hh, sync->defaultradiususers, raditer);
        if (raditer->name) {
            free(raditer->name);
        }
        free(raditer);
    }

    clear_intercept_time_events(&(sync->upcoming_intercept_events));
    if (sync->upcomingtimerfd != -1) {
        close(sync->upcomingtimerfd);
    }

    free_all_users(sync->allusers);
    clear_user_intercept_list(sync->userintercepts);
    free_all_ipintercepts(&(sync->ipintercepts));
    free_coreserver_list(sync->coreservers);
    free_all_voipintercepts(&(sync->knownvoips));

    if (sync->outgoing) {
        destroy_net_buffer(sync->outgoing, NULL);
    }

    if (sync->incoming) {
        destroy_net_buffer(sync->incoming, NULL);
    }

    if (sync->radiusplugin) {
        destroy_access_plugin(sync->radiusplugin);
    }

    if(sync->ssl){
        SSL_free(sync->ssl);
    }

    purge_unused_udpsink_mappings(sync);

    sync->allusers = NULL;
    sync->ipintercepts = NULL;
    sync->knownvoips = NULL;
    sync->defaultradiususers = NULL;
    sync->userintercepts = NULL;
    sync->outgoing = NULL;
    sync->incoming = NULL;
    sync->radiusplugin = NULL;
    sync->activeips = NULL;

    if (sync->zmq_packet_return) {
        zmq_close(sync->zmq_packet_return);
    }

    pthread_mutex_init(&(haltinfo.mutex), NULL);
    pthread_cond_init(&(haltinfo.cond), NULL);

    while (haltattempts < 10) {

        if (sync->zmq_colsock) {
            int x;
            openli_state_update_t recvd;

            do {
                x = zmq_recv(sync->zmq_colsock, &recvd, sizeof(recvd),
                        ZMQ_DONTWAIT);
                if (x < 0 && errno == EAGAIN) {
                    continue;
                }
                if (x < 0) {
                    break;
                }

                if (recvd.type == OPENLI_UPDATE_RADIUS ||
                        recvd.type == OPENLI_UPDATE_GTP) {
                    trace_destroy_packet(RECVD_PKT);
                }
            } while (x >= 0);
            zmq_setsockopt(sync->zmq_colsock, ZMQ_LINGER, &zero, sizeof(zero));
            zmq_close(sync->zmq_colsock);
            sync->zmq_colsock = NULL;
        }

        pthread_mutex_lock(&(sync->glob->mutex));
        HASH_ITER(hh, sync->glob->udpsinks, sink, tmpsink) {
            if (sink->tid != 0) {
                // send a HALT message to the thread and wait for exit
                openli_export_recv_t *msg;
                msg = calloc(1, sizeof(openli_export_recv_t));
                msg->type = OPENLI_EXPORT_HALT;
                msg->data.haltinfo = NULL;
                publish_openli_msg(sink->zmq_control, msg);
            }
            HASH_DELETE(hh, sync->glob->udpsinks, sink);
            destroy_colsync_udp_sink(sink);
        }
        pthread_mutex_unlock(&(sync->glob->mutex));


        HASH_ITER(hh, sync->x2x3_queues, xpush, xtmp) {
            if (xpush->zmq_socket) {
                HALT_THREADS(&(xpush->zmq_socket), 1);
                zmq_close(xpush->zmq_socket);
            }
            HASH_DELETE(hh, sync->x2x3_queues, xpush);
            if (xpush->identifier) {
                free(xpush->identifier);
            }
            if (xpush->listenaddr) {
                free(xpush->listenaddr);
            }
            if (xpush->listenport) {
                free(xpush->listenport);
            }
            free(xpush);
        }

        HALT_THREADS(sync->zmq_sipsocks, sync->sipcount);
        HALT_THREADS(sync->zmq_emailsocks, sync->emailcount);
        HALT_THREADS(sync->zmq_gtpsocks, sync->gtpcount);
        HALT_THREADS(sync->zmq_sctpsocks, sync->sctpcount);
        HALT_THREADS(sync->zmq_pubsocks, sync->pubsockcount);
        HALT_THREADS(sync->zmq_fwdctrlsocks, sync->forwardcount);
        break;
    }

    pthread_mutex_destroy(&(haltinfo.mutex));
    pthread_cond_destroy(&(haltinfo.cond));

    clear_zmq_socket_array(sync->zmq_sipsocks, sync->sipcount);
    clear_zmq_socket_array(sync->zmq_emailsocks, sync->emailcount);
    clear_zmq_socket_array(sync->zmq_gtpsocks, sync->gtpcount);
    clear_zmq_socket_array(sync->zmq_pubsocks, sync->pubsockcount);
    clear_zmq_socket_array(sync->zmq_sctpsocks, sync->sctpcount);
    clear_zmq_socket_array(sync->zmq_fwdctrlsocks, sync->forwardcount);

}

static ipintercept_t *find_ipintercept_by_liid_authcc(collector_sync_t *sync,
        char *liid, char *authcc) {

    ipintercept_t *ipint;
    char key[2048];

    if (liid == NULL || authcc == NULL) {
        return NULL;
    }
    snprintf(key, sizeof(key), "%s-%s", authcc, liid);
    HASH_FIND(hh_liid, sync->ipintercepts, key, strlen(key), ipint);
    return ipint;
}

static void create_unused_udpsink_mapping_from_sink(collector_sync_t *sync,
        colsync_udp_sink_t *sink) {

    intercept_udp_sink_t *config;
    saved_udpsink_mapping_t *map;

    if (sink == NULL) {
        return;
    }

    HASH_FIND(hh, sync->unavailable_udpsinks, sink->key, strlen(sink->key),
            map);
    if (map) {
        // shouldn't happen, maybe something left over?
        HASH_DELETE(hh, sync->unavailable_udpsinks, map);
        clean_intercept_udp_sink(map->config);
        free(map->config);
        free(map->key);
        free(map);
    }

    config = calloc(1, sizeof(intercept_udp_sink_t));
    config->collectorid = strdup(sink->identifier);
    config->key = strdup(sink->key);
    config->listenaddr = strdup(sink->listenaddr);
    config->listenport = strdup(sink->listenport);
    if (sink->sourcehost) {
        config->sourcehost = strdup(sink->sourcehost);
    } else {
        config->sourcehost = NULL;
    }
    if (sink->sourceport) {
        config->sourceport = strdup(sink->sourceport);
    } else {
        config->sourceport = NULL;
    }
    config->direction = sink->direction;
    config->encapfmt = sink->encapfmt;
    config->cin = sink->cin;
    config->liid = strdup(sink->attached_liid);
    config->authcc = strdup(sink->attached_authcc);

    map = calloc(1, sizeof(saved_udpsink_mapping_t));
    map->config = config;
    map->key = strdup(config->key);
    HASH_ADD_KEYPTR(hh, sync->unavailable_udpsinks, map->key, strlen(map->key),
            map);

}

static void halt_udp_sink_thread(colsync_udp_sink_t *sink) {

    openli_export_recv_t *msg;

    if (!sink) {
        return;
    }
    if (sink->attached_liid == NULL) {
        return;
    }
    msg = calloc(1, sizeof(openli_export_recv_t));
    msg->type = OPENLI_EXPORT_INTERCEPT_OVER;
    msg->data.cept.liid = strdup(sink->attached_liid);
    msg->data.cept.authcc = strdup(sink->attached_authcc);
    msg->data.cept.cepttype = OPENLI_INTERCEPT_TYPE_IP;
    publish_openli_msg(sink->zmq_control, msg);

    free(sink->attached_liid);
    sink->attached_liid = NULL;
    free(sink->attached_authcc);
    sink->attached_authcc = NULL;

    zmq_close(sink->zmq_control);
    sink->zmq_control = NULL;
    sink->tid = 0;
}

static int create_udp_sink_thread(collector_sync_t *sync,
        colsync_udp_sink_t *sink, intercept_udp_sink_t *config) {

    ipintercept_t *ipint;
    udp_sink_worker_args_t *args;
    char sockname[1024];
    int hwm = 1000, timeout=1000;
    struct timeval tv;
    openli_export_recv_t *msg;

    ipint = find_ipintercept_by_liid_authcc(sync, config->liid,
            config->authcc);
    if (!ipint) {
        if (sync->instruct_log) {
            logger(LOG_INFO, "OpenLI: received UDP sink configuration for LIID %s, but this LIID is unknown?", config->liid);
        }
        return -1;
    }

    snprintf(sockname, 1024, "inproc://openliudpsink_sync-%s", sink->key);
    sink->zmq_control = zmq_socket(sync->glob->zmq_ctxt, ZMQ_PUSH);
    if (zmq_setsockopt(sink->zmq_control, ZMQ_SNDHWM, &hwm, sizeof(hwm)) < 0) {
        logger(LOG_INFO,
                "OpenLI: error while configuring control ZMQ for UDP sink %s: %s",
                sink->key, strerror(errno));
        return -1;
    }
    if (zmq_setsockopt(sink->zmq_control, ZMQ_SNDTIMEO, &timeout,
                sizeof(timeout)) < 0) {
        logger(LOG_INFO,
                "OpenLI: error while configuring control ZMQ for UDP sink %s: %s",
                sink->key, strerror(errno));
        return -1;
    }

    if (zmq_bind(sink->zmq_control, sockname) < 0) {
        logger(LOG_INFO,
                "OpenLI: error when connecting to control ZMQ for UDP sink %s: %s",
                sink->key, strerror(errno));
        return -1;
    }

    sink->attached_liid = strdup(config->liid);
    sink->attached_authcc = strdup(config->authcc);
    sink->cin = config->cin;
    sink->encapfmt = config->encapfmt;
    sink->direction = config->direction;
    sink->sourcehost = config->sourcehost;
    config->sourcehost = NULL;
    sink->sourceport = config->sourceport;
    config->sourceport = NULL;

    args = calloc(1, sizeof(udp_sink_worker_args_t));

    args->key = strdup(sink->key);
    args->listenport = strdup(sink->listenport);
    args->listenaddr = strdup(sink->listenaddr);
    args->liid = strdup(sink->attached_liid);
    args->authcc = strdup(ipint->common.authcc);
    args->delivcc = strdup(ipint->common.delivcc);
    args->zmq_ctxt = sync->glob->zmq_ctxt;
    args->trackerid = ipint->common.seqtrackerid;
    args->direction = sink->direction;
    args->encapfmt = sink->encapfmt;
    args->cin = sink->cin;
    if (sink->sourcehost) {
        args->sourcehost = strdup(sink->sourcehost);
    }
    if (sink->sourceport) {
        args->sourceport = strdup(sink->sourceport);
    }

    pthread_create(&(sink->tid), NULL, start_udp_sink_worker, (void *)args);
    pthread_detach(sink->tid);

    gettimeofday(&tv, NULL);
    if (tv.tv_sec >= ipint->common.tostart_time &&
            (ipint->common.toend_time == 0 ||
                tv.tv_sec < ipint->common.toend_time)) {
        // IRI begin
        create_ipiri_job_from_vendor(sync, ipint, sink->cin,
                OPENLI_IPIRI_STARTWHILEACTIVE);
        // send a copy of cept to the newly started worker thread
        msg = create_intercept_details_msg(&(ipint->common),
                OPENLI_INTERCEPT_TYPE_IP);
        msg->data.cept.username = strdup(ipint->username);
        msg->data.cept.accesstype = ipint->accesstype;
        publish_openli_msg(sink->zmq_control, msg);
    }

    return 0;
}

static int handle_lea_withdrawal(collector_sync_t *sync, uint8_t *provmsg,
        uint16_t msglen) {

    liagency_t *lea = calloc(1, sizeof(liagency_t));

    if (decode_lea_withdrawal(provmsg, msglen, lea) < 0) {
        logger(LOG_INFO,
                "OpenLI: failed to decode agency withdrawal sent by the provisioner");
        free_liagency(lea);
        return -1;
    }

    pthread_rwlock_wrlock(sync->digest_config_mutex);
    remove_agency_digest_config(&(sync->digest_config->map), lea->agencyid);
    pthread_rwlock_unlock(sync->digest_config_mutex);
    free_liagency(lea);
    return 0;
}

static int update_ics_signing_key(collector_sync_t *sync, uint8_t *provmsg,
        uint16_t msglen) {

    EVP_PKEY *pkey = NULL, *oldkey = NULL;
    if (decode_ics_signing_key(provmsg, msglen, &pkey) < 0) {
        logger(LOG_INFO,
                "OpenLI collector: failed to decode ICS signing key sent by the provisioner");
        return -1;
    }
    pthread_rwlock_wrlock(sync->info_mutex);
    oldkey = sync->info->digestsigningkey;
    sync->info->digestsigningkey = pkey;
    pthread_rwlock_unlock(sync->info_mutex);

    if (oldkey) {
        EVP_PKEY_free(oldkey);
    }
    return 0;
}

static int update_digest_config(collector_sync_t *sync, uint8_t *provmsg,
        uint16_t msglen) {

    char *agencyid = NULL;
    char *operatorid = NULL;
    liagency_digest_config_t *agdigest = NULL;

    if (decode_lea_digest_config(provmsg, msglen, &agencyid, &agdigest,
            &operatorid) < 0) {
        logger(LOG_INFO,
                "OpenLI: failed to decode agency digest configuration sent by the provisioner");
        return -1;
    }

    pthread_rwlock_wrlock(sync->digest_config_mutex);

    update_agency_digest_config_map(&(sync->digest_config->map), agencyid,
            agdigest, operatorid);

    pthread_rwlock_unlock(sync->digest_config_mutex);
    // do NOT free agdigest, as this is now owned by the map
    if (agencyid) free(agencyid);
    if (operatorid) free(operatorid);
    return 0;
}

static int update_collector_global_config(collector_sync_t *sync,
        uint8_t *provmsg, uint16_t msglen) {

    char *newconfig = NULL;
    int rmqchanged = 0, tlschanged = 0, tlsgroupchanged = 0, i;
    int to_restart = 0;

    if (decode_updated_component_configuration(provmsg, msglen,
            &newconfig) < 0) {
        logger(LOG_INFO,
                "OpenLI: failed to decode component configuration update from the provisioner");
        return -1;
    }

    if (newconfig == NULL) {
        return 0;
    }

    pthread_mutex_lock(sync->glob->configupdate_mutex);

    /* We end up parsing the config JSON multiple times here, which is
     * maybe a bit wasteful but probably won't have a major impact.
     */

    pthread_rwlock_wrlock(sync->sipconfig_mutex);
    handle_sip_config_changes(sync->sipconfig, &(sync->glob->configupdates),
            newconfig);
    pthread_rwlock_unlock(sync->sipconfig_mutex);

    pthread_rwlock_wrlock(sync->info_mutex);
    handle_identity_config_changes(sync->info, &(sync->glob->configupdates),
            newconfig);

    handle_tls_config_changes(sync->parent_global, &(sync->glob->configupdates),
            newconfig, &tlschanged, &tlsgroupchanged);

    handle_rmq_config_changes(sync->rmqconfig, &(sync->glob->configupdates),
            newconfig, &rmqchanged);

    handle_input_config_changes(sync->parent_global,
            &(sync->glob->configupdates), newconfig);

    pthread_rwlock_unlock(sync->info_mutex);

    pthread_rwlock_wrlock(&(sync->parent_global->email_config_mutex));
    handle_email_config_changes(sync->parent_global,
            &(sync->glob->configupdates), newconfig);
    pthread_rwlock_unlock(&(sync->parent_global->email_config_mutex));

    handle_workerthread_config_changes(newconfig, &to_restart,
            &(sync->glob->configupdates));

    if (to_restart) {
        collector_restart = 1;
    }

    __atomic_store_n(&config_write_required, 1, __ATOMIC_RELEASE);

    if (tlsgroupchanged) {
        x_input_t *xinp, *xtmp;
        /* Need to re-create the SSL context to include the new groups list */
        if (sync->parent_global->sslconf.ctx) {
            SSL_CTX_free(sync->parent_global->sslconf.ctx);
            sync->parent_global->sslconf.ctx = NULL;
        }
        if (create_ssl_context(&(sync->parent_global->sslconf)) < 0) {
            logger(LOG_ERR, "OpenLI: failed to re-create SSL context after provisioner updated our tlsgroups");
        } else if (sync->parent_global->sslconf.tlsgroups) {
            logger(LOG_INFO, "OpenLI: re-created SSL context with updated tlsgroups (%s)", sync->parent_global->sslconf.tlsgroups);
        } else {
            logger(LOG_INFO, "OpenLI: re-created SSL context with default tlsgroups");
        }

        /* Make sure the xinputs use the new TLS context as well */
        pthread_rwlock_wrlock(sync->xinput_mutex);
        HASH_ITER(hh, *(sync->glob_xinputs), xinp, xtmp) {
            pthread_mutex_lock(&(xinp->sslmutex));
            xinp->ssl_ctx = sync->parent_global->sslconf.ctx;
            xinp->ssl_ctx_bad = 0;
            pthread_mutex_unlock(&(xinp->sslmutex));
        }
        pthread_rwlock_unlock(sync->xinput_mutex);
    }
    pthread_mutex_unlock(sync->glob->configupdate_mutex);

    if (tlschanged || tlsgroupchanged) {
        logger(LOG_INFO, "TLS configuration updated by provisioner -- updating forwarders and reconnecting mediators");

        for (i = 0; i < sync->parent_global->forwarding_threads; i++) {
            pthread_mutex_lock(&(sync->parent_global->forwarders[i].sslmutex));
            sync->parent_global->forwarders[i].tlsrequired =
                    sync->parent_global->etsitls;
            if (sync->parent_global->sslconf.ctx &&
                    sync->parent_global->etsitls) {
                sync->parent_global->forwarders[i].ctx =
                        sync->parent_global->sslconf.ctx;
            } else {
                sync->parent_global->forwarders[i].ctx = NULL;
            }

            pthread_mutex_unlock(&(sync->parent_global->forwarders[i].sslmutex));
        }
        sync_reconnect_all_mediators(sync);
    }

    if (rmqchanged) {
        logger(LOG_INFO,
                "OpenLI: RMQ buffering on collectors %s by provisioner config update",
                sync->rmqconfig->enabled ? "enabled": "disabled");
        sync_publish_rmq_config(sync);
    }

    free(newconfig);
    return 0;

}

static int forward_provmsg_to_workers(void **zmq_socks, int sockcount,
        uint8_t *provmsg, uint16_t msglen, openli_proto_msgtype_t msgtype,
        const char *workertype) {

    openli_export_recv_t *topush;
    int i, ret, errcount = 0;

    for (i = 0; i < sockcount; i++) {
        topush = (openli_export_recv_t *)calloc(1,
                sizeof(openli_export_recv_t));

        topush->type = OPENLI_EXPORT_PROVISIONER_MESSAGE;
        topush->data.provmsg.msgtype = msgtype;
        topush->data.provmsg.msgbody = (uint8_t *)malloc(msglen);
        memcpy(topush->data.provmsg.msgbody, provmsg, msglen);
        topush->data.provmsg.msglen = msglen;

        ret = zmq_send(zmq_socks[i], &topush, sizeof(topush), 0);
        if (ret < 0) {
            logger(LOG_INFO, "Unable to forward provisioner message to %s worker %d: %s", workertype, i, strerror(errno));

            free(topush->data.provmsg.msgbody);
            free(topush);

            errcount ++;
            continue;
        }
    }

    return 1;

}

int sync_thread_send_provisioner_auth(collector_sync_t *sync) {
    char uuidstr[1024];

    if (sync->outgoing == NULL) {
        return 0;
    }

    pthread_rwlock_rdlock(sync->info_mutex);
    /* Put our auth message onto the outgoing buffer */
    uuid_unparse(sync->info->uuid, uuidstr);

    if (push_auth_onto_net_buffer(sync->outgoing, OPENLI_PROTO_COLLECTOR_AUTH,
            sync->info->jsonconfig, uuidstr) < 0) {
        pthread_rwlock_unlock(sync->info_mutex);
        if (sync->instruct_fail == 0) {
            logger(LOG_INFO,"OpenLI: collector is unable to queue auth message.");
        }
        sync->instruct_fail = 1;
        sync_disconnect_provisioner(sync, 0);
        return 0;
    }
    pthread_rwlock_unlock(sync->info_mutex);
    sync->instruct_events = ZMQ_POLLIN | ZMQ_POLLOUT | ZMQ_POLLERR;
    return 1;
}


static inline void push_coreserver_msg(collector_sync_t *sync,
        coreserver_t *cs, uint8_t msgtype) {

    sync_sendq_t *sendq, *tmp;
    pthread_mutex_lock(&(sync->glob->mutex));
    HASH_ITER(hh, (sync_sendq_t *)(sync->glob->collector_queues), sendq, tmp) {
        openli_pushed_t msg;

        memset(&msg, 0, sizeof(openli_pushed_t));
        msg.type = msgtype;
        msg.data.coreserver = deep_copy_coreserver(cs);
        libtrace_message_queue_put(sendq->q, (void *)(&msg));
    }
    pthread_mutex_unlock(&(sync->glob->mutex));
}

void sync_thread_publish_session_purge(collector_sync_t *sync) {

    sync_sendq_t *qtmp, *sendq;
    openli_pushed_t msg;
    ip_to_session_t *iter, *tmp;

    HASH_ITER(hh, (sync_sendq_t *)sync->glob->collector_queues, sendq, qtmp) {
        memset(&msg, 0, sizeof(openli_pushed_t));
        msg.type = OPENLI_PUSH_PURGE_SESSIONS;
        libtrace_message_queue_put(sendq->q, (void *)(&msg));
    }
    free_all_users(sync->allusers);

    HASH_ITER(hh, sync->activeips, iter, tmp) {
        HASH_DELETE(hh, sync->activeips, iter);
        free(iter->session);
        free(iter->owner);
        free(iter);
    }

    sync->allusers = NULL;
    sync->activeips = NULL;
    sync->radiusplugin->uncouple_parsed_data(sync->radiusplugin);
}

static inline void push_hup_reload_to_collectors(libtrace_message_queue_t *q) {
    openli_pushed_t msg;

    memset(&msg, 0, sizeof(openli_pushed_t));
    msg.type = OPENLI_PUSH_HUP_RELOAD;
    libtrace_message_queue_put(q, (void *)(&msg));
}

void sync_thread_publish_reload(collector_sync_t *sync) {

    size_t i;
    openli_export_recv_t *expmsg;
    colsync_udp_sink_t *sink, *tmp;
    saved_udpsink_mapping_t *map;
    ipintercept_t *ipint;
    sync_sendq_t *qtmp, *sendq;

    pthread_mutex_lock(&(sync->glob->mutex));
    HASH_ITER(hh, sync->glob->udpsinks, sink, tmp) {
        /* Stop any UDP sinks that have been removed from our configuration */
        if (sink->running == 0) {
            if (sink->attached_liid) {
                // put this intercept back into the unused set, just in case
                // it gets reconfigured later on
                create_unused_udpsink_mapping_from_sink(sync, sink);

                ipint = find_ipintercept_by_liid_authcc(sync,
                        sink->attached_liid, sink->attached_authcc);
                if (ipint) {
                    create_ipiri_job_from_vendor(sync, ipint, sink->cin,
                           OPENLI_IPIRI_ENDWHILEACTIVE);
                }
                halt_udp_sink_thread(sink);
            }
            HASH_DELETE(hh, sync->glob->udpsinks, sink);
            destroy_colsync_udp_sink(sink);
            continue;
        }

        if (sink->attached_liid) {
            continue;
        }

        /* Start any UDP sinks that have been added to our configuration, and
         * correspond to a previously announced intercept->UDPsink mapping.
         */
        HASH_FIND(hh, sync->unavailable_udpsinks, sink->key, strlen(sink->key),
                map);
        if (!map) {
            continue;
        }
        if (create_udp_sink_thread(sync, sink, map->config) >= 0) {
            HASH_DELETE(hh, sync->unavailable_udpsinks, map);
            clean_intercept_udp_sink(map->config);
            free(map->config);
            free(map->key);
            free(map);
        }
    }
    pthread_mutex_unlock(&(sync->glob->mutex));

    HASH_ITER(hh, (sync_sendq_t *)sync->glob->collector_queues, sendq, qtmp) {
        push_hup_reload_to_collectors(sendq->q);
    }

    for (i = 0; i < sync->pubsockcount; i++) {
        expmsg = (openli_export_recv_t *)calloc(1,
                sizeof(openli_export_recv_t));
        expmsg->type = OPENLI_EXPORT_RECONFIGURE_INTERCEPTS;
        expmsg->data.packet = NULL;

        publish_openli_msg(sync->zmq_pubsocks[i], expmsg);
    }
    sync_thread_send_provisioner_auth(sync);
}

static int export_raw_sync_packet_content(access_plugin_t *p,
        collector_sync_t *sync, ipintercept_t *ipint, void *parseddata,
        uint32_t seqno, uint32_t cin) {

    openli_export_recv_t *msg;
    uint8_t *ipptr = NULL;
    uint16_t iplen;
    struct timeval tv;
    openli_pcap_header_t *pcap;

    int iteration = 0;

    do {
        ipptr = p->get_ip_contents(p, parseddata, &iplen, iteration);

        if (!ipptr) {
            break;
        }

        msg = (openli_export_recv_t *)calloc(1, sizeof(openli_export_recv_t));
        msg->type = OPENLI_EXPORT_RAW_SYNC;
        msg->destid = ipint->common.destid;

        msg->data.rawip.ipcontent = malloc(iplen +
                sizeof(openli_pcap_header_t));
        memcpy(msg->data.rawip.ipcontent + sizeof(openli_pcap_header_t), ipptr,
                iplen);
        msg->data.rawip.liid_key = strdup(ipint->common.liid_key);
        msg->data.rawip.ipclen = iplen + sizeof(openli_pcap_header_t);
        msg->data.rawip.seqno = seqno;
        msg->data.rawip.cin = cin;

        /* XXX should probably add a plugin callback to get the timestamp
         * for the packet, but since this code path is GTP specific and I'm
         * planning to rewrite GTP handling soon, I'll just use 'now' as
         * a substitute in the meantime.
         */
        gettimeofday(&tv, NULL);
        pcap = (openli_pcap_header_t *)msg->data.rawip.ipcontent;
        pcap->ts_sec = tv.tv_sec;
        pcap->ts_usec = tv.tv_usec;
        pcap->wirelen = iplen;
        pcap->caplen = iplen;
        iteration ++;

        publish_openli_msg(sync->zmq_pubsocks[ipint->common.seqtrackerid], msg);
    } while (ipptr);

    return iteration;
}

static int create_iri_from_packet_event(collector_sync_t *sync,
        access_session_t *sess, ipintercept_t *ipint, access_plugin_t *p,
        void *parseddata) {
	struct timeval now;

    if (ipint->common.tomediate == OPENLI_INTERCEPT_OUTPUTS_CCONLY) {
        return 0;
    }

	gettimeofday(&now, NULL);
	if (!INTERCEPT_IS_ACTIVE(ipint, now)) {
		return 0;
	}

    if (ipint->accesstype == INTERNET_ACCESS_TYPE_MOBILE) {
        return create_mobiri_job_from_packet(sync, sess, ipint, p, parseddata);
    }

    return create_ipiri_job_from_packet(sync, sess, ipint, p, parseddata);
}

static int create_iri_from_session(collector_sync_t *sync,
        access_session_t *sess, ipintercept_t *ipint, uint8_t special) {

	struct timeval now;

    if (ipint->common.tomediate == OPENLI_INTERCEPT_OUTPUTS_CCONLY) {
        return 0;
    }

	gettimeofday(&now, NULL);
	if (!INTERCEPT_IS_ACTIVE(ipint, now)) {
		return 0;
	}

    if (ipint->accesstype == INTERNET_ACCESS_TYPE_MOBILE) {
        return create_mobiri_job_from_session(sync, sess, ipint, special);
    }

    return create_ipiri_job_from_session(sync, sess, ipint, special);

}

static void generate_startend_ipiris(collector_sync_t *sync,
		ipintercept_t *ipint, time_t tstamp) {

    int irirequired;
    access_session_t *sess, *tmp2;
    static_ipranges_t *ipr, *tmpr;
    internet_user_t *user;
    colsync_udp_sink_t *sink, *sinktmp;
    openli_export_recv_t *msg;

    if (ipint->common.toend_time <= tstamp && ipint->common.toend_time != 0) {
        irirequired = OPENLI_IPIRI_ENDWHILEACTIVE;
    } else if (ipint->common.tostart_time <= tstamp &&
				ipint->common.tostart_time != 0) {
        irirequired = OPENLI_IPIRI_STARTWHILEACTIVE;
    } else {
        return;
    }

    HASH_ITER(hh, ipint->statics, ipr, tmpr) {
        create_ipiri_job_from_iprange(sync, ipr, ipint, irirequired);
    }

    /* If we're relying on UDP sinks, send an IRI BEGIN WHILE ACTIVE and
     * tell the sink about the intercept now
     */
    pthread_mutex_lock(&(sync->glob->mutex));
    if (irirequired == OPENLI_IPIRI_STARTWHILEACTIVE && sync->glob->udpsinks) {
        // send one IRI per sink, but we are trusting that the seqtracker
        // will de-duplicate any that are using the same session ID
        // (e.g. one sink is "from", the other is "to" the target)
        HASH_ITER(hh, sync->glob->udpsinks, sink, sinktmp) {
            if (sink->attached_liid == NULL || strcmp(sink->attached_liid,
                    ipint->common.liid) != 0) {
                continue;
            }
            create_ipiri_job_from_vendor(sync, ipint, sink->cin, irirequired);

            msg = create_intercept_details_msg(&(ipint->common),
                    OPENLI_INTERCEPT_TYPE_IP);
            msg->data.cept.username = strdup(ipint->username);
            msg->data.cept.accesstype = ipint->accesstype;
            publish_openli_msg(sink->zmq_control, msg);
        }
    }

    if (irirequired == OPENLI_IPIRI_ENDWHILEACTIVE && sync->glob->udpsinks) {

        /* make sure we tell any UDP sinks to halt */
        HASH_ITER(hh, sync->glob->udpsinks, sink, sinktmp) {
            /* Put an END WHILE ACTIVE IRI on the queue */
            if (sink->attached_liid == NULL || strcmp(sink->attached_liid,
                    ipint->common.liid) != 0) {
                continue;
            }
            create_ipiri_job_from_vendor(sync, ipint, sink->cin, irirequired);

            if (sink->attached_liid && strcmp(sink->attached_liid,
                    ipint->common.liid) == 0) {
                halt_udp_sink_thread(sink);
            }
        }
    }
    pthread_mutex_unlock(&(sync->glob->mutex));

    user = lookup_user_by_intercept(sync->allusers, ipint);

    if (user == NULL) {
        return;
    }

    /* Update all IP sessions for the target */
    HASH_ITER(hh, user->sessions, sess, tmp2) {
        create_iri_from_session(sync, sess, ipint, irirequired);
    }

}

static inline void push_static_iprange_to_collectors(
        libtrace_message_queue_t *q, ipintercept_t *ipint,
        static_ipranges_t *ipr) {

    openli_pushed_t msg;
    staticipsession_t *staticsess = NULL;

    if (ipr->liid == NULL || ipr->rangestr == NULL) {
        return;
    }

    staticsess = create_staticipsession(ipint, ipr->rangestr, ipr->cin);

    memset(&msg, 0, sizeof(openli_pushed_t));
    msg.type = OPENLI_PUSH_IPRANGE;
    msg.data.iprange = staticsess;

    libtrace_message_queue_put(q, (void *)(&msg));

}

static inline void push_static_iprange_modify_to_collectors(
        libtrace_message_queue_t *q, ipintercept_t *ipint,
        static_ipranges_t *ipr) {

    openli_pushed_t msg;
    staticipsession_t *staticsess = NULL;

    if (ipr->liid == NULL || ipr->rangestr == NULL) {
        return;
    }

    staticsess = create_staticipsession(ipint, ipr->rangestr, ipr->cin);
    memset(&msg, 0, sizeof(openli_pushed_t));
    msg.type = OPENLI_PUSH_MODIFY_IPRANGE;
    msg.data.iprange = staticsess;

    libtrace_message_queue_put(q, (void *)(&msg));
}

static inline void push_static_iprange_remove_to_collectors(
        libtrace_message_queue_t *q, ipintercept_t *ipint,
        static_ipranges_t *ipr) {

    openli_pushed_t msg;
    staticipsession_t *staticsess = NULL;

    if (ipr->liid == NULL || ipr->rangestr == NULL) {
        return;
    }

    staticsess = create_staticipsession(ipint, ipr->rangestr, ipr->cin);
    memset(&msg, 0, sizeof(openli_pushed_t));
    msg.type = OPENLI_PUSH_REMOVE_IPRANGE;
    msg.data.iprange = staticsess;

    libtrace_message_queue_put(q, (void *)(&msg));

}

static inline void push_single_vendmirrorid(libtrace_message_queue_t *q,
        ipintercept_t *ipint, uint8_t msgtype) {

    vendmirror_intercept_t *jm;
    openli_pushed_t msg;

    if (ipint->vendmirrorid == OPENLI_VENDOR_MIRROR_NONE) {
        return;
    }

    jm = create_vendmirror_intercept(ipint);
    if (!jm) {
        logger(LOG_INFO,
                "OpenLI: ran out of memory while creating JMirror intercept message.");
        return;
    }

    memset(&msg, 0, sizeof(openli_pushed_t));
    msg.type = msgtype;
    msg.data.mirror = jm;

    libtrace_message_queue_put(q, (void *)(&msg));
}

static void push_all_coreservers(coreserver_t *servers,
        libtrace_message_queue_t *q) {

    coreserver_t *cs, *tmp;
    HASH_ITER(hh, servers, cs, tmp) {
        openli_pushed_t msg;

        memset(&msg, 0, sizeof(openli_pushed_t));
        msg.type = OPENLI_PUSH_CORESERVER;
        msg.data.coreserver = deep_copy_coreserver(cs);
        libtrace_message_queue_put(q, (void *)(&msg));
    }
}

static int send_to_provisioner(collector_sync_t *sync) {

    int ret;
    openli_proto_msgtype_t err = OPENLI_PROTO_NO_MESSAGE;

    ret = transmit_net_buffer(sync->outgoing, &err);
    if (ret == -1) {
        /* Something went wrong */
        if (sync->instruct_log) {
            nb_log_transmit_error(err);
            logger(LOG_INFO,
                    "OpenLI: error sending message from collector to provisioner.");
        }
        return -1;
    }

    if (ret == 0) {
        /* Everything has been sent successfully, no more to send right now. */
        sync->instruct_events = ZMQ_POLLIN;
    }

    return 1;
}

static void save_unused_udpsink_mapping(collector_sync_t *sync,
        intercept_udp_sink_t *config) {

    saved_udpsink_mapping_t *newmap;

    if (!config) {
        return;
    }

    HASH_FIND(hh, sync->unavailable_udpsinks, config->key, strlen(config->key),
            newmap);
    if (newmap) {
        clean_intercept_udp_sink(newmap->config);
        free(newmap->config);
        newmap->config = config;
        return;
    }

    newmap = calloc(1, sizeof(saved_udpsink_mapping_t));
    newmap->key = strdup(config->key);
    newmap->config = config;
    HASH_ADD_KEYPTR(hh, sync->unavailable_udpsinks, newmap->key,
            strlen(newmap->key), newmap);

}

static void remove_unused_udpsink_mapping(collector_sync_t *sync, char *key) {

    saved_udpsink_mapping_t *remmap;

    if (!key) {
        return;
    }

    HASH_FIND(hh, sync->unavailable_udpsinks, key, strlen(key), remmap);
    if (!remmap) {
        return;
    }

    HASH_DELETE(hh, sync->unavailable_udpsinks, remmap);
    clean_intercept_udp_sink(remmap->config);
    free(remmap->config);
    free(remmap->key);
    free(remmap);
}

static int sync_remove_intercept_udpsink(collector_sync_t *sync,
        uint8_t *intmsg, uint16_t msglen) {

    intercept_udp_sink_t config;
    colsync_udp_sink_t *sink;
    openli_export_recv_t *msg;

    if (decode_intercept_udpsink_removal(intmsg, msglen, &config) == -1) {
        if (sync->instruct_log) {
            logger(LOG_INFO,
                    "OpenLI: received invalid UDP sink configuration from provisioner for removal.");
            clean_intercept_udp_sink(&config);
            return -1;
        }
    }

    pthread_mutex_lock(&(sync->glob->mutex));
    HASH_FIND(hh, sync->glob->udpsinks, config.key, strlen(config.key), sink);
    if (!sink) {
        remove_unused_udpsink_mapping(sync, config.key);
        clean_intercept_udp_sink(&config);
        pthread_mutex_unlock(&(sync->glob->mutex));
        return 0;
    }
    if (sink->attached_liid == NULL) {
        clean_intercept_udp_sink(&config);
        pthread_mutex_unlock(&(sync->glob->mutex));
        return 0;
    }
    if (strcmp(sink->attached_liid, config.liid) != 0) {
        clean_intercept_udp_sink(&config);
        pthread_mutex_unlock(&(sync->glob->mutex));
        return 0;
    }

    msg = calloc(1, sizeof(openli_export_recv_t));
    msg->type = OPENLI_EXPORT_HALT;
    msg->data.haltinfo = NULL;
    publish_openli_msg(sink->zmq_control, msg);

    free(sink->attached_liid);
    sink->attached_liid = NULL;

    zmq_close(sink->zmq_control);
    sink->zmq_control = NULL;
    sink->tid = 0;
    clean_intercept_udp_sink(&config);
    pthread_mutex_unlock(&(sync->glob->mutex));
    return 1;
}

static void sync_update_existing_intercept_udpsink(colsync_udp_sink_t *sink,
        intercept_udp_sink_t *config) {

    openli_export_recv_t *msg;

    sink->cin = config->cin;
    sink->encapfmt = config->encapfmt;
    sink->direction = config->direction;

    if (sink->sourcehost && !config->sourcehost) {
        free(sink->sourcehost);
        sink->sourcehost = NULL;
    } else if (!sink->sourcehost && config->sourcehost) {
        sink->sourcehost = config->sourcehost;
        config->sourcehost = NULL;
    } else if (sink->sourcehost && config->sourcehost &&
            strcmp(sink->sourcehost, config->sourcehost) != 0) {
        free(sink->sourcehost);
        sink->sourcehost = config->sourcehost;
        config->sourcehost = NULL;
    }

    if (sink->sourceport && !config->sourceport) {
        free(sink->sourceport);
        sink->sourceport = NULL;
    } else if (!sink->sourceport && config->sourceport) {
        sink->sourceport = config->sourceport;
        config->sourceport = NULL;
    } else if (sink->sourceport && config->sourceport &&
            strcmp(sink->sourceport, config->sourceport) != 0) {
        free(sink->sourceport);
        sink->sourceport = config->sourceport;
        config->sourceport = NULL;
    }

    msg = calloc(1, sizeof(openli_export_recv_t));
    msg->type = OPENLI_EXPORT_UDP_SINK_ARGS;
    /* Only these parameters are affected by a modification */
    msg->data.udpargs.direction = config->direction;
    msg->data.udpargs.encapfmt = config->encapfmt;
    msg->data.udpargs.cin = config->cin;
    if (sink->sourceport) {
        msg->data.udpargs.sourceport = strdup(sink->sourceport);
    }
    if (sink->sourcehost) {
        msg->data.udpargs.sourcehost = strdup(sink->sourcehost);
    }

    publish_openli_msg(sink->zmq_control, msg);
}

static int sync_modify_intercept_udpsink(collector_sync_t *sync,
        uint8_t *intmsg, uint16_t msglen) {

    intercept_udp_sink_t *config;
    colsync_udp_sink_t *sink;

    config = calloc(1, sizeof(intercept_udp_sink_t));
    if (decode_intercept_udpsink_modify(intmsg, msglen, config) == -1) {
        if (sync->instruct_log) {
            logger(LOG_INFO, "OpenLI: received invalid UDP sink configuration from provisioner for modifying.");
        }
        clean_intercept_udp_sink(config);
        free(config);
        return -1;
    }

    pthread_mutex_lock(&(sync->glob->mutex));
    HASH_FIND(hh, sync->glob->udpsinks, config->key, strlen(config->key), sink);
    if (!sink) {
        save_unused_udpsink_mapping(sync, config);
        pthread_mutex_unlock(&(sync->glob->mutex));
        return 0;
    }
    if (sink->attached_liid == NULL) {
        clean_intercept_udp_sink(config);
        free(config);
        pthread_mutex_unlock(&(sync->glob->mutex));
        return 0;
    }
    if (strcmp(sink->attached_liid, config->liid) != 0) {
        if (sync->instruct_log) {
            logger(LOG_INFO,
                    "OpenLI: received modification request for UDP sink %s, but the LIIDs do not match? (%s vs %s)",
                    sink->key, sink->attached_liid, config->liid);
        }
        clean_intercept_udp_sink(config);
        free(config);
        pthread_mutex_unlock(&(sync->glob->mutex));
        return -1;
    }
    sync_update_existing_intercept_udpsink(sink, config);
    pthread_mutex_unlock(&(sync->glob->mutex));
    clean_intercept_udp_sink(config);
    free(config);

    return 1;
}

static int sync_new_intercept_udpsink(collector_sync_t *sync, uint8_t *intmsg,
        uint16_t msglen) {

    intercept_udp_sink_t *config;
    colsync_udp_sink_t *sink;
    int ret = -1;

    config = calloc(1, sizeof(intercept_udp_sink_t));
    if (decode_intercept_udpsink_announcement(intmsg, msglen, config) == -1) {
        if (sync->instruct_log) {
            logger(LOG_INFO, "OpenLI: received invalid UDP sink configuration from provisioner.");
        }
        clean_intercept_udp_sink(config);
        free(config);
        return -1;
    }

    pthread_mutex_lock(&(sync->glob->mutex));
    HASH_FIND(hh, sync->glob->udpsinks, config->key, strlen(config->key),
            sink);
    if (!sink) {
        /* we don't operate this sink, so we don't need to start a thread
         * now but let's remember the details in case the sink config gets
         * added later on and we get HUPped */
        save_unused_udpsink_mapping(sync, config);
        pthread_mutex_unlock(&(sync->glob->mutex));
        return 0;
    }
    if (sink->attached_liid) {
        if (strcmp(sink->attached_liid, config->liid) != 0) {
            logger(LOG_INFO,
                    "OpenLI: UDP sink %s is already in use by LIID %s, so cannot assign LIID %s to it as well", sink->key, sink->attached_liid, config->liid);
            clean_intercept_udp_sink(config);
            free(config);
            pthread_mutex_unlock(&(sync->glob->mutex));
            return -1;
        }
        /* This must just be some sort of re-announcement? */
        sync_update_existing_intercept_udpsink(sink, config);
        pthread_mutex_unlock(&(sync->glob->mutex));
        clean_intercept_udp_sink(config);
        free(config);
        return 0;
    }

    if (create_udp_sink_thread(sync, sink, config) < 0) {
        ret = -1;
    } else {
        ret = 1;
    }

    pthread_mutex_unlock(&(sync->glob->mutex));
    clean_intercept_udp_sink(config);
    free(config);
    return ret;
}

static int new_staticiprange(collector_sync_t *sync, uint8_t *intmsg,
        uint16_t msglen) {

    static_ipranges_t *ipr, *found;
    ipintercept_t *ipint;
    sync_sendq_t *tmp, *sendq;
	struct timeval now;

    ipr = (static_ipranges_t *)malloc(sizeof(static_ipranges_t));

    if (decode_staticip_announcement(intmsg, msglen, ipr) == -1) {
        if (sync->instruct_log) {
            logger(LOG_INFO,
                    "OpenLI: received invalid static IP range from provisioner.");
        }
        free(ipr);
        return -1;
    }

    ipint = find_ipintercept_by_liid_authcc(sync, ipr->liid, ipr->authcc);
    if (!ipint) {
        if (sync->instruct_log) {
            logger(LOG_INFO,
                "OpenLI: received static IP range for LIID %s, but this LIID is unknown?",
                ipr->liid);
        }
        free(ipr);
        return -1;
    }

    HASH_FIND(hh, ipint->statics, ipr->rangestr, strlen(ipr->rangestr), found);
    if (found) {
        found->awaitingconfirm = 0;
        free_single_staticiprange(ipr);
        return 1;
    }

    logger(LOG_INFO,
            "OpenLI: intercepting static IP range %s for LIID %s, AuthCC %s",
            ipr->rangestr, ipint->common.liid, ipint->common.authcc);

    /* XXX assumes each range corresponds to a unique session, not
     * necessarily true but probably doesn't matter too much as this is just
     * some informational stat tracking */
    pthread_mutex_lock(sync->glob->stats_mutex);
    sync->glob->stats->ipsessions_added_diff ++;
    sync->glob->stats->ipsessions_added_total ++;
    pthread_mutex_unlock(sync->glob->stats_mutex);

    HASH_ADD_KEYPTR(hh, ipint->statics, ipr->rangestr,
            strlen(ipr->rangestr), ipr);

    if (ipint->common.tomediate != OPENLI_INTERCEPT_OUTPUTS_CCONLY) {
    	gettimeofday(&now, NULL);
	    if (INTERCEPT_IS_ACTIVE(ipint, now)) {
	        create_ipiri_job_from_iprange(sync, ipr, ipint, OPENLI_IPIRI_STARTWHILEACTIVE);
	    }
    }

    HASH_ITER(hh, (sync_sendq_t *)(sync->glob->collector_queues),
            sendq, tmp) {
        push_static_iprange_to_collectors(sendq->q, ipint, ipr);
    }

    return 1;
}

static int modify_staticiprange(collector_sync_t *sync, static_ipranges_t *ipr)
{

    static_ipranges_t *found;
    ipintercept_t *ipint;
    sync_sendq_t *tmp, *sendq;


    ipint = find_ipintercept_by_liid_authcc(sync, ipr->liid, ipr->authcc);
    if (!ipint) {
        if (sync->instruct_log) {
            logger(LOG_INFO,
                "OpenLI: received static IP range to modify for LIID %s, but this LIID is unknown?",
                ipr->liid);
        }
        free(ipr);
        return -1;
    }

    HASH_FIND(hh, ipint->statics, ipr->rangestr, strlen(ipr->rangestr), found);
    if (found) {
        logger(LOG_INFO, "OpenLI: modifying capture of IP prefix %s for LIID %s -- CIN was %u, now %u",
                ipr->rangestr, ipr->liid, found->cin, ipr->cin);
        found->cin = ipr->cin;
        HASH_ITER(hh, (sync_sendq_t *)(sync->glob->collector_queues),
                sendq, tmp) {
            push_static_iprange_modify_to_collectors(sendq->q, ipint, found);
        }
    }

    return 1;
}

static int update_staticiprange(collector_sync_t *sync, static_ipranges_t *ipr,
        ipintercept_t *ipint, int irirequired) {

    static_ipranges_t *found;
    sync_sendq_t *tmp, *sendq;

    HASH_FIND(hh, ipint->statics, ipr->rangestr, strlen(ipr->rangestr), found);
    if (found) {
        openli_pushed_t pmsg;
        if (irirequired != -1) {
            create_ipiri_job_from_iprange(sync, found, ipint, irirequired);
        }
        HASH_ITER(hh, (sync_sendq_t *)(sync->glob->collector_queues),
                sendq, tmp) {

            memset(&pmsg, 0, sizeof(pmsg));
            pmsg.type = OPENLI_PUSH_UPDATE_IPRANGE_INTERCEPT;
            pmsg.data.iprange = create_staticipsession(ipint, found->rangestr,
                    found->cin);
            libtrace_message_queue_put(sendq->q, &pmsg);
        }
    }
    return 0;
}

static int remove_staticiprange(collector_sync_t *sync, static_ipranges_t *ipr)
{

    static_ipranges_t *found;
    ipintercept_t *ipint;
    sync_sendq_t *tmp, *sendq;


    ipint = find_ipintercept_by_liid_authcc(sync, ipr->liid, ipr->authcc);
    if (!ipint) {
        if (sync->instruct_log) {
            logger(LOG_INFO,
                "OpenLI: received static IP range to remove for LIID %s, but this LIID is unknown?",
                ipr->liid);
        }
        free(ipr);
        return -1;
    }

    HASH_FIND(hh, ipint->statics, ipr->rangestr, strlen(ipr->rangestr), found);
    if (found) {
        create_ipiri_job_from_iprange(sync, found, ipint,
                OPENLI_IPIRI_ENDWHILEACTIVE);
        HASH_ITER(hh, (sync_sendq_t *)(sync->glob->collector_queues),
                sendq, tmp) {
            push_static_iprange_remove_to_collectors(sendq->q, ipint, ipr);
        }

        logger(LOG_INFO, "OpenLI: removing capture of IP prefix %s for LIID %s",
                ipr->rangestr, ipr->liid);

        /* XXX assumes each range corresponds to a unique session, not
         * necessarily true but probably doesn't matter too much as this is just
         * some informational stat tracking */
        pthread_mutex_lock(sync->glob->stats_mutex);
        sync->glob->stats->ipsessions_ended_diff ++;
        sync->glob->stats->ipsessions_ended_total ++;
        pthread_mutex_unlock(sync->glob->stats_mutex);
        HASH_DELETE(hh, ipint->statics, found);
        free_single_staticiprange(found);
    }

    return 1;
}

static void update_vendmirror_intercept(collector_sync_t *sync,
        ipintercept_t *ipint, int irirequired UNUSED) {

    openli_pushed_t pmsg;
    vendmirror_intercept_t *mirror;
    sync_sendq_t *sendq, *tmp;

    HASH_ITER(hh, (sync_sendq_t *)sync->glob->collector_queues, sendq, tmp) {
        mirror = create_vendmirror_intercept(ipint);
        memset(&pmsg, 0, sizeof(openli_pushed_t));
        pmsg.type = OPENLI_PUSH_UPDATE_VENDMIRROR_INTERCEPT;

        pmsg.data.mirror = mirror;
        libtrace_message_queue_put(sendq->q, &pmsg);
    }

    /* TODO create an IRI for this vendmirror intercept, if required */
    /* This requires us to know the CIN, which we currently do not have
     * access to -- just another bit of information we need to get from the
     * collector threads eventually...
     */
}


/* Used to push either OPENLI_PUSH_HALT_IPINTERCEPT or
 * OPENLI_PUSH_UPDATE_IPINTERCEPT to all collector threads.
 */
static void push_session_update_to_threads(void *sendqs,
        access_session_t *sess, ipintercept_t *ipint, int updatetype) {

    sync_sendq_t *sendq, *tmp;

    HASH_ITER(hh, (sync_sendq_t *)sendqs, sendq, tmp) {
        push_session_update_to_collector_queue(sendq->q, ipint, sess,
                updatetype);
    }

}

static inline void push_ipintercept_halt_to_threads(collector_sync_t *sync,
        ipintercept_t *ipint, uint8_t justuser) {

    internet_user_t *user;
    access_session_t *sess, *tmp2;
    static_ipranges_t *ipr, *tmpr;

    if (!justuser) {
        logger(LOG_INFO, "OpenLI: collector will stop intercepting traffic for LIID  %s", ipint->common.liid);

        /* Remove all static IP ranges for this intercept -- its over */
        HASH_ITER(hh, ipint->statics, ipr, tmpr) {
            remove_staticiprange(sync, ipr);
        }
    } else {
        logger(LOG_INFO, "OpenLI: collector will stop intercepting for the user currently associated with LIID %s", ipint->common.liid);
    }

    user = lookup_user_by_intercept(sync->allusers, ipint);

    if (user == NULL) {
        return;
    }

    /* Cancel all IP sessions for the target */
    HASH_ITER(hh, user->sessions, sess, tmp2) {
        /* TODO skip sessions that were never active */

        create_iri_from_session(sync, sess, ipint, OPENLI_IPIRI_ENDWHILEACTIVE);
        push_session_update_to_threads(sync->glob->collector_queues, sess,
                ipint, OPENLI_PUSH_HALT_IPINTERCEPT);
    }

}

static void push_ipintercept_update_to_threads(collector_sync_t *sync,
        ipintercept_t *ipint, ipintercept_t *modified) {

    internet_user_t *user;
    access_session_t *sess, *tmp2;
    static_ipranges_t *ipr, *tmpr;
    struct timeval now;
    int irirequired = -1;

    logger(LOG_INFO, "OpenLI: collector is updating intercept for LIID %s", ipint->common.liid);

    /* In cases where a change to start or end time have changed whether
     * an active session is now being intercepted or not, we need to force
     * an appropriate IRI.
     */
    gettimeofday(&now, NULL);

    if (ipint->common.toend_time > now.tv_sec &&
            (modified->common.toend_time > 0 &&
             modified->common.toend_time <= now.tv_sec) &&
            ipint->common.tostart_time < now.tv_sec) {
        /* End time has been brought forward and intercept is now inactive */
        irirequired = OPENLI_IPIRI_ENDWHILEACTIVE;
    } else if (ipint->common.tostart_time >= now.tv_sec &&
            modified->common.tostart_time < now.tv_sec &&
            (modified->common.toend_time == 0 ||
             modified->common.toend_time > now.tv_sec)) {
        /* Start time has come forward and intercept is now active */
        irirequired = OPENLI_IPIRI_STARTWHILEACTIVE;
    } else if (modified->common.tostart_time < now.tv_sec &&
            ipint->common.tostart_time < now.tv_sec &&
            ipint->common.toend_time != 0 &&
            ipint->common.toend_time <= now.tv_sec &&
            (modified->common.toend_time == 0 ||
             modified->common.toend_time > now.tv_sec)) {
        /* Catch case where an intercept had ended, but has been extended
         * to become active again.
         *
         * XXX can LEAs handle the combination of IRIs that is going to
         * result? does the spec say anything about this?
         */
        irirequired = OPENLI_IPIRI_STARTWHILEACTIVE;
    }

    /* Update all static IP ranges for this intercept */
    HASH_ITER(hh, ipint->statics, ipr, tmpr) {
        update_staticiprange(sync, ipr, ipint, irirequired);
    }

    /* If this is a vendmirror intercept, update it */
    if (ipint->vendmirrorid == modified->vendmirrorid) {
        if (ipint->vendmirrorid != OPENLI_VENDOR_MIRROR_NONE) {
            update_vendmirror_intercept(sync, ipint, irirequired);
        }
    }

    user = lookup_user_by_intercept(sync->allusers, ipint);

    if (user == NULL) {
        return;
    }

    /* Update all IP sessions for the target */
    HASH_ITER(hh, user->sessions, sess, tmp2) {
        if (irirequired != -1) {
            create_iri_from_session(sync, sess, ipint, irirequired);
        }

        push_session_update_to_threads(sync->glob->collector_queues, sess,
                ipint, OPENLI_PUSH_UPDATE_IPINTERCEPT);
    }

}

static int new_mediator(collector_sync_t *sync, uint8_t *provmsg,
        uint16_t msglen) {

    size_t i;
    openli_mediator_t med;
    openli_export_recv_t *expmsg;
    col_known_mediator_t *found = NULL;

    if (decode_mediator_announcement(provmsg, msglen, &med) == -1) {
        if (sync->instruct_log) {
            logger(LOG_INFO, "OpenLI: received invalid mediator announcement from provisioner.");
        }
        return -1;
    }

    if (med.ipstr == NULL || med.portstr == NULL) {
        if (sync->instruct_log) {
            logger(LOG_INFO, "OpenLI: received mediator announcement from provisioner without IP or port.");
        }
        return -1;
    }

    logger(LOG_INFO, "OpenLI: new mediator announcement for %s:%s",
            med.ipstr, med.portstr);
    for (i = 0; i < sync->forwardcount; i++) {
        expmsg = (openli_export_recv_t *)calloc(1,
                sizeof(openli_export_recv_t));
        expmsg->type = OPENLI_EXPORT_MEDIATOR;
        expmsg->data.med.mediatorid = med.mediatorid;
        expmsg->data.med.ipstr = strdup(med.ipstr);
        expmsg->data.med.portstr = strdup(med.portstr);

        publish_openli_msg(sync->zmq_fwdctrlsocks[i], expmsg);
    }

    pthread_rwlock_wrlock(sync->info_mutex);
    HASH_FIND(hh, sync->info->known_mediators, &med.mediatorid,
            sizeof(med.mediatorid), found);
    if (!found) {
        found = calloc(1, sizeof(col_known_mediator_t));
        found->mediatorid = med.mediatorid;
        found->ipstr = strdup(med.ipstr);
        found->portstr = strdup(med.portstr);
        found->status = OPENLI_DEST_STATE_DISCONNECTED;

        HASH_ADD_KEYPTR(hh, sync->info->known_mediators, &(found->mediatorid),
                sizeof(found->mediatorid), found);
    } else {
        if (strcmp(found->ipstr, med.ipstr) != 0 ||
                strcmp(found->portstr, med.portstr) != 0) {

            free(found->ipstr);
            free(found->portstr);
            found->ipstr = strdup(med.ipstr);
            found->portstr = strdup(med.portstr);
            found->status = OPENLI_DEST_STATE_DISCONNECTED;
        }
    }

    pthread_rwlock_unlock(sync->info_mutex);

    free(med.ipstr);
    free(med.portstr);

    return 1;
}

static int remove_mediator(collector_sync_t *sync, uint8_t *provmsg,
        uint16_t msglen) {

    size_t i;
    openli_mediator_t med;
    openli_export_recv_t *expmsg;
    col_known_mediator_t *found = NULL;

    if (decode_mediator_withdraw(provmsg, msglen, &med) == -1) {
        if (sync->instruct_log) {
            logger(LOG_INFO, "OpenLI: received invalid mediator withdrawal from provisioner.");
        }
        return -1;
    }

    for (i = 0; i < sync->forwardcount; i++) {
        expmsg = (openli_export_recv_t *)calloc(1,
                sizeof(openli_export_recv_t));
        expmsg->type = OPENLI_EXPORT_DROP_SINGLE_MEDIATOR;
        expmsg->data.med.mediatorid = med.mediatorid;
        expmsg->data.med.ipstr = NULL;
        expmsg->data.med.portstr = NULL;

        publish_openli_msg(sync->zmq_fwdctrlsocks[i], expmsg);
    }

    pthread_rwlock_wrlock(sync->info_mutex);
    HASH_FIND(hh, sync->info->known_mediators, &med.mediatorid,
            sizeof(med.mediatorid), found);
    if (found) {
        HASH_DELETE(hh, sync->info->known_mediators, found);
        free(found->ipstr);
        free(found->portstr);
        free(found);
    }

    pthread_rwlock_unlock(sync->info_mutex);
    free(med.ipstr);
    free(med.portstr);
    return 1;
}


static int forward_new_coreserver(collector_sync_t *sync, uint8_t *provmsg,
        uint16_t msglen) {
    coreserver_t *cs, *found;
    int addedvm;

    cs = (coreserver_t *)calloc(1, sizeof(coreserver_t));

    if (decode_coreserver_announcement(provmsg, msglen, cs) == -1) {
        if (sync->instruct_log) {
            logger(LOG_INFO, "OpenLI: received invalid core server announcement from provisioner.");
        }
        free_single_coreserver(cs);
        return -1;
    }

    if (cs->servertype == OPENLI_CORE_SERVER_ALUMIRROR ||
            cs->servertype == OPENLI_CORE_SERVER_JMIRROR ||
            cs->servertype == OPENLI_CORE_SERVER_CISCOMIRROR) {
        addedvm = handle_vendormirror_config_change(sync->parent_global,
                sync->glob, cs, 0);
        if (addedvm) {
            push_coreserver_msg(sync, cs, OPENLI_PUSH_CORESERVER);
            logger(LOG_INFO,
                    "OpenLI: collector has added %s to its %s list.",
                    cs->serverkey, coreserver_type_to_string(cs->servertype));
        }
        free_single_coreserver(cs);
    } else {
        HASH_FIND(hh, sync->coreservers, cs->serverkey, strlen(cs->serverkey),
                found);
        if (found) {
            /* Already in the core server list? */
            found->awaitingconfirm = 0;
            free_single_coreserver(cs);
        } else {
            /* New core server, pass on to all collector threads */
            HASH_ADD_KEYPTR(hh, sync->coreservers, cs->serverkey,
                    strlen(cs->serverkey), cs);
            push_coreserver_msg(sync, cs, OPENLI_PUSH_CORESERVER);
            logger(LOG_INFO,
                    "OpenLI: collector has added %s to its %s core server list.",
                    cs->serverkey, coreserver_type_to_string(cs->servertype));
        }
    }
    return 1;
}

static int forward_remove_coreserver(collector_sync_t *sync, uint8_t *provmsg,
        uint16_t msglen) {

    coreserver_t *cs, *found;
    int removedvm;

    cs = (coreserver_t *)calloc(1, sizeof(coreserver_t));
    if (decode_coreserver_withdraw(provmsg, msglen, cs) == -1) {
        if (sync->instruct_log) {
            logger(LOG_INFO, "OpenLI: received invalid core server withdrawal from provisioner.");
        }
        free_single_coreserver(cs);
        return -1;
    }

    if (cs->servertype == OPENLI_CORE_SERVER_ALUMIRROR ||
            cs->servertype == OPENLI_CORE_SERVER_JMIRROR ||
            cs->servertype == OPENLI_CORE_SERVER_CISCOMIRROR) {

        removedvm = handle_vendormirror_config_change(sync->parent_global,
                sync->glob, cs, 1);
        if (removedvm) {
            push_coreserver_msg(sync, cs, OPENLI_PUSH_REMOVE_CORESERVER);
            logger(LOG_INFO,
                    "OpenLI: collector has removed %s from its %s list.",
                    cs->serverkey, coreserver_type_to_string(cs->servertype));
        }
    } else {
        HASH_FIND(hh, sync->coreservers, cs->serverkey, strlen(cs->serverkey),
            found);
        if (!found) {
            if (sync->instruct_log) {
                logger(LOG_INFO, "OpenLI sync: asked to remove %s server %s, but we don't have any record of it?",
                        coreserver_type_to_string(cs->servertype), cs->serverkey);
            }
        } else {
            push_coreserver_msg(sync, cs, OPENLI_PUSH_REMOVE_CORESERVER);
            logger(LOG_INFO,
                    "OpenLI: collector has removed %s from its %s core server list.",
                    cs->serverkey, coreserver_type_to_string(cs->servertype));
            HASH_DELETE(hh, sync->coreservers, found);
            free_single_coreserver(found);
        }
    }
    free_single_coreserver(cs);
    return 1;
}

static void withdraw_xid(collector_sync_t *sync, ipintercept_t *ipint) {

    x_input_sync_t *xsync, *xtmp;
    openli_export_recv_t *msg;

    HASH_ITER(hh, sync->x2x3_queues, xsync, xtmp) {
        msg = calloc(1, sizeof(openli_export_recv_t));
        msg->type = OPENLI_EXPORT_INTERCEPT_OVER;
        msg->data.cept.liid = strdup(ipint->common.liid);
        msg->data.cept.cepttype = OPENLI_INTERCEPT_TYPE_IP;
        publish_openli_msg(xsync->zmq_socket, msg);
    }
}

static void announce_xid(collector_sync_t *sync, ipintercept_t *ipint) {

    x_input_sync_t *xsync, *xtmp;
    openli_export_recv_t *msg;

    HASH_ITER(hh, sync->x2x3_queues, xsync, xtmp) {
        msg = create_intercept_details_msg(&(ipint->common),
                OPENLI_INTERCEPT_TYPE_IP);
        msg->data.cept.username = strdup(ipint->username);
        msg->data.cept.accesstype = ipint->accesstype;
        publish_openli_msg(xsync->zmq_socket, msg);
    }

    /* Don't worry about incrementing session counts -- that's something
     * that will happen when we see a new correlation ID + XID combination
     * in the X2/X3 threads
     */
}

static void update_liid_mapping_from_email_intercept(collector_sync_t *sync,
        uint8_t *provmsg, uint16_t msglen, openli_proto_msgtype_t msgtype) {

    emailintercept_t *decode;

    decode = calloc(1, sizeof(voipintercept_t));

    if (msgtype == OPENLI_PROTO_HALT_EMAILINTERCEPT) {
        if (decode_emailintercept_halt(provmsg, msglen, decode) < 0) {
            free_single_emailintercept(decode);
            return;
        }
        pthread_rwlock_wrlock(sync->liid_agency_mutex);
        remove_liid_to_agency_map_entry(&(sync->liid_agency_map->map),
                decode->common.liid_key);
        pthread_rwlock_unlock(sync->liid_agency_mutex);
    } else if (msgtype == OPENLI_PROTO_MODIFY_EMAILINTERCEPT) {
        if (decode_emailintercept_modify(provmsg, msglen, decode) < 0) {
            free_single_emailintercept(decode);
            return;
        }
        pthread_rwlock_wrlock(sync->liid_agency_mutex);
        update_liid_to_agency_map(&(sync->liid_agency_map->map),
                decode->common.liid_key, decode->common.targetagency);
        pthread_rwlock_unlock(sync->liid_agency_mutex);
    } else if (msgtype == OPENLI_PROTO_START_EMAILINTERCEPT) {
        if (decode_emailintercept_start(provmsg, msglen, decode) < 0) {
            free_single_emailintercept(decode);
            return;
        }
        pthread_rwlock_wrlock(sync->liid_agency_mutex);
        update_liid_to_agency_map(&(sync->liid_agency_map->map),
                decode->common.liid_key, decode->common.targetagency);
        pthread_rwlock_unlock(sync->liid_agency_mutex);

    }
    free_single_emailintercept(decode);
}

static int x2x3_sync_voipintercept(collector_sync_t *sync, uint8_t *provmsg,
        uint16_t msglen, openli_proto_msgtype_t msgtype) {

    x_input_sync_t *xsync, *xtmp;
    openli_export_recv_t *msg;
    voipintercept_t *decode;
    decode = calloc(1, sizeof(voipintercept_t));

    /* XXX Updating the LIID to agency map here for VoIP intercepts to
     * save on having to do a second decode in a separate function. It is
     * a bit unintuitive, hence the note here in case somebody decides to
     * mess with this code later on.
     *
     */

    if (msgtype == OPENLI_PROTO_HALT_VOIPINTERCEPT) {

        if (decode_voipintercept_halt(provmsg, msglen, decode) < 0) {
            /* Don't bother logging, the SIP workers will complain enough */
            free_single_voipintercept(decode);
            return -1;
        }
        pthread_rwlock_wrlock(sync->liid_agency_mutex);
        remove_liid_to_agency_map_entry(&(sync->liid_agency_map->map),
                decode->common.liid_key);
        pthread_rwlock_unlock(sync->liid_agency_mutex);
    } else if (msgtype == OPENLI_PROTO_MODIFY_VOIPINTERCEPT) {
        if (decode_voipintercept_modify(provmsg, msglen, decode) < 0) {
            free_single_voipintercept(decode);
            return -1;
        }
        pthread_rwlock_wrlock(sync->liid_agency_mutex);
        update_liid_to_agency_map(&(sync->liid_agency_map->map),
                decode->common.liid_key, decode->common.targetagency);
        pthread_rwlock_unlock(sync->liid_agency_mutex);

    } else {
        if (decode_voipintercept_start(provmsg, msglen, decode) < 0) {
            free_single_voipintercept(decode);
            return -1;
        }
        pthread_rwlock_wrlock(sync->liid_agency_mutex);
        update_liid_to_agency_map(&(sync->liid_agency_map->map),
                decode->common.liid_key, decode->common.targetagency);
        pthread_rwlock_unlock(sync->liid_agency_mutex);
    }

    if (decode->common.liid == NULL) {
        free_single_voipintercept(decode);
        return -1;
    }

    if (decode->common.xid_count == 0) {
        /* No XID, so don't bother forwarding to the X2/X3 threads */
        free_single_voipintercept(decode);
        return 0;
    }

    HASH_ITER(hh, sync->x2x3_queues, xsync, xtmp) {
        msg = create_intercept_details_msg(&(decode->common),
                OPENLI_INTERCEPT_TYPE_VOIP);
        if (msgtype == OPENLI_PROTO_HALT_VOIPINTERCEPT) {
            msg->type = OPENLI_EXPORT_INTERCEPT_OVER;
        }
        publish_openli_msg(xsync->zmq_socket, msg);
    }

    free_single_voipintercept(decode);
    return 1;
}

static inline void announce_vendormirror_id(collector_sync_t *sync,
        ipintercept_t *ipint) {

    sync_sendq_t *sendq, *tmp;
    logger(LOG_INFO,
            "OpenLI: received IP intercept from provisioner for Vendor Mirrored ID %u (LIID %s, authCC %s, start time %lu, end time %lu)",
            ipint->vendmirrorid, ipint->common.liid, ipint->common.authcc,
            ipint->common.tostart_time,
            ipint->common.toend_time);
    HASH_ITER(hh, (sync_sendq_t *)(sync->glob->collector_queues),
            sendq, tmp) {
        push_single_vendmirrorid(sendq->q, ipint,
                OPENLI_PUSH_VENDMIRROR_INTERCEPT);
    }

    /* TODO Do we need to create an IRI-Begin here too? Probably */
    pthread_mutex_lock(sync->glob->stats_mutex);
    sync->glob->stats->ipsessions_added_diff ++;
    sync->glob->stats->ipsessions_added_total ++;
    pthread_mutex_unlock(sync->glob->stats_mutex);
}

static void push_cc_exclude_withdraw(collector_sync_t *sync,
        ipintercept_t *cept) {

    sync_sendq_t *tmp, *sendq;
    openli_pushed_t msg;

    HASH_ITER(hh, (sync_sendq_t *)(sync->glob->collector_queues), sendq, tmp) {
        memset(&msg, 0, sizeof(openli_pushed_t));
        msg.type = OPENLI_PUSH_REMOVE_IPCC_FILTERS;
        msg.data.liid = strdup(cept->common.liid_key);
        libtrace_message_queue_put(sendq->q, (void *)(&msg));
    }
}

static void push_cc_exclude_tries(collector_sync_t *sync,
        ipintercept_t *cept) {

    sync_sendq_t *tmp, *sendq;
    openli_pushed_t msg;

    if (cept->cc_exclude_tries == NULL) {
        return;
    }

    HASH_ITER(hh, (sync_sendq_t *)(sync->glob->collector_queues), sendq, tmp) {
        memset(&msg, 0, sizeof(openli_pushed_t));
        msg.type = OPENLI_PUSH_UPDATE_IPCC_FILTERS;
        msg.data.cc_exclude = cept->cc_exclude_tries;
        libtrace_message_queue_put(sendq->q, (void *)(&msg));
    }
}

static void push_existing_user_sessions(collector_sync_t *sync,
        ipintercept_t *cept) {

    sync_sendq_t *tmp, *sendq;
    internet_user_t *user;

    user = lookup_user_by_intercept(sync->allusers, cept);

    if (user) {
        access_session_t *sess, *tmp2;

        HASH_ITER(hh, user->sessions, sess, tmp2) {
            HASH_ITER(hh, (sync_sendq_t *)(sync->glob->collector_queues),
                    sendq, tmp) {
                push_session_ips_to_collector_queue(sendq->q, cept, sess);
            }

            create_iri_from_session(sync, sess, cept,
                    OPENLI_IPIRI_STARTWHILEACTIVE);
        }
    }

}

static openli_cc_prefix_filter_t *construct_openli_cc_prefix_filter(
        ipintercept_t *cept, int colqueues) {

    openli_cc_prefix_filter_t *tries;
    size_t i;
    openli_cc_prefix_filter_result_t res;

    tries = openli_cc_prefix_filter_create(cept->common.liid_key,
            1 + colqueues);
    for (i = 0; i < cept->cc_exclude_count; i++) {
        res = openli_cc_prefix_filter_add_cidr(tries, cept->cc_exclude_cidrs[i]);
        if (res == OPENLI_CC_PREFIX_FILTER_DUPLICATE) {
            continue;
        }
        if (res != OPENLI_CC_PREFIX_FILTER_OK) {
            logger(LOG_INFO,
                    "OpenLI collector: unable to add IPCC filter prefix '%s' to LIID %s: %s",
                    cept->cc_exclude_cidrs[i], cept->common.liid_key,
                    openli_cc_prefix_filter_result_string(res));
            openli_cc_prefix_filter_destroy(tries);
            return NULL;
        }
    }

    return tries;
}

static int insert_new_ipintercept(collector_sync_t *sync, ipintercept_t *cept) {

    openli_export_recv_t *expmsg;

    if (sync->pubsockcount <= 1) {
        cept->common.seqtrackerid = 0;
    } else {
        cept->common.seqtrackerid = hash_liid(cept->common.liid_key) % sync->pubsockcount;
    }

    if (cept->vendmirrorid != OPENLI_VENDOR_MIRROR_NONE) {

        /* Don't need to wait for a session to start an ALU intercept.
         * The CIN is contained within the packet and only valid
         * interceptable packets should have the intercept ID we're
         * looking for.
         *
         * TODO allow config that will force us to wait for a session
         * instead, i.e. if the vendor is configured to NOT set the session
         * ID in the shim.
         */
        announce_vendormirror_id(sync, cept);
    }
    if (cept->common.xid_count > 0) {
        announce_xid(sync, cept);
    } else if (cept->username != NULL) {
        logger(LOG_INFO,
                "OpenLI: received IP intercept from provisioner (LIID %s, authCC %s, start time %lu, end time %lu)",
                cept->common.liid, cept->common.authcc,
                cept->common.tostart_time, cept->common.toend_time);
    }

    HASH_ADD_KEYPTR(hh_liid, sync->ipintercepts, cept->common.liid_key,
            cept->common.liid_key_len, cept);

    add_new_intercept_time_event(&(sync->upcoming_intercept_events), cept,
            &(cept->common));

    pthread_mutex_lock(sync->glob->stats_mutex);
    sync->glob->stats->ipintercepts_added_diff ++;
    sync->glob->stats->ipintercepts_added_total ++;
    pthread_mutex_unlock(sync->glob->stats_mutex);

    pthread_rwlock_wrlock(sync->liid_agency_mutex);
    update_liid_to_agency_map(&(sync->liid_agency_map->map),
            cept->common.liid_key, cept->common.targetagency);
    pthread_rwlock_unlock(sync->liid_agency_mutex);

    expmsg = create_intercept_details_msg(&(cept->common),
            OPENLI_INTERCEPT_TYPE_IP);
    publish_openli_msg(sync->zmq_pubsocks[cept->common.seqtrackerid], expmsg);

    if (cept->cc_exclude_count > 0) {
        cept->cc_exclude_tries = construct_openli_cc_prefix_filter(cept,
                HASH_CNT(hh, (sync_sendq_t *)sync->glob->collector_queues));
        if (cept->cc_exclude_tries) {
            push_cc_exclude_tries(sync, cept);
        }
    }

    if (cept->username) {
        push_existing_user_sessions(sync, cept);
        add_intercept_to_user_intercept_list(&sync->userintercepts, cept);
    }

    return 1;
}

static inline void remove_vendormirror_id(collector_sync_t *sync,
        ipintercept_t *ipint) {

    sync_sendq_t *sendq, *tmp;
    logger(LOG_INFO,
            "OpenLI: removing IP intercept for Vendor Mirrored ID %u (LIID %s, authCC %s)",
            ipint->vendmirrorid, ipint->common.liid, ipint->common.authcc);

    HASH_ITER(hh, (sync_sendq_t *)(sync->glob->collector_queues),
            sendq, tmp) {
        push_single_vendmirrorid(sendq->q, ipint,
                OPENLI_PUSH_HALT_VENDMIRROR_INTERCEPT);
    }
    pthread_mutex_lock(sync->glob->stats_mutex);
    sync->glob->stats->ipsessions_ended_diff ++;
    sync->glob->stats->ipsessions_ended_total ++;
    pthread_mutex_unlock(sync->glob->stats_mutex);
}

static void remove_ip_intercept(collector_sync_t *sync, ipintercept_t *ipint) {

    openli_export_recv_t *expmsg;
    colsync_udp_sink_t *sink, *tmpsink;
    size_t i;

    if (!ipint) {
        logger(LOG_INFO,
                "OpenLI: received withdrawal for IP intercept %s but it is not present in the sync intercept list?",
                ipint->common.liid);
        return;
    }

    push_ipintercept_halt_to_threads(sync, ipint, 0);
    push_cc_exclude_withdraw(sync, ipint);
    HASH_DELETE(hh_liid, sync->ipintercepts, ipint);
    if (ipint->username) {
        remove_intercept_from_user_intercept_list(&sync->userintercepts, ipint);
    }
    remove_intercept_time_event(&(sync->upcoming_intercept_events),
            &(ipint->common));

    expmsg = (openli_export_recv_t *)calloc(1, sizeof(openli_export_recv_t));
    expmsg->type = OPENLI_EXPORT_INTERCEPT_OVER;
    expmsg->data.cept.liid = strdup(ipint->common.liid);
    expmsg->data.cept.authcc = strdup(ipint->common.authcc);
    expmsg->data.cept.delivcc = strdup(ipint->common.delivcc);
    expmsg->data.cept.seqtrackerid = ipint->common.seqtrackerid;

    pthread_mutex_lock(sync->glob->stats_mutex);
    sync->glob->stats->ipintercepts_ended_diff ++;
    sync->glob->stats->ipintercepts_ended_total ++;
    pthread_mutex_unlock(sync->glob->stats_mutex);

    if (ipint->vendmirrorid != OPENLI_VENDOR_MIRROR_NONE) {
        remove_vendormirror_id(sync, ipint);
    }

    pthread_mutex_lock(&(sync->glob->mutex));
    HASH_ITER(hh, sync->glob->udpsinks, sink, tmpsink) {
        if (sink->attached_liid == NULL) {
            continue;
        }
        if (strcmp(sink->attached_liid, ipint->common.liid) == 0 &&
                strcmp(sink->attached_authcc, ipint->common.authcc) == 0) {
            // send an IRI END
            create_ipiri_job_from_vendor(sync, ipint, sink->cin,
                   OPENLI_IPIRI_ENDWHILEACTIVE);
            halt_udp_sink_thread(sink);
        }
    }
    pthread_mutex_unlock(&(sync->glob->mutex));

    pthread_rwlock_wrlock(sync->liid_agency_mutex);
    remove_liid_to_agency_map_entry(&(sync->liid_agency_map->map),
            ipint->common.liid_key);
    pthread_rwlock_unlock(sync->liid_agency_mutex);

    withdraw_xid(sync, ipint);
    publish_openli_msg(sync->zmq_pubsocks[ipint->common.seqtrackerid], expmsg);
    for (i = 0; i < sync->forwardcount; i++) {
        expmsg = (openli_export_recv_t *)calloc(1,
                sizeof(openli_export_recv_t));
        expmsg->type = OPENLI_EXPORT_INTERCEPT_OVER;
        expmsg->data.cept.liid = strdup(ipint->common.liid);
        expmsg->data.cept.authcc = strdup(ipint->common.authcc);
        expmsg->data.cept.delivcc = strdup(ipint->common.delivcc);
        expmsg->data.cept.seqtrackerid = ipint->common.seqtrackerid;
        publish_openli_msg(sync->zmq_fwdctrlsocks[i], expmsg);
    }
    free_single_ipintercept(ipint);
}

static int update_modified_intercept(collector_sync_t *sync,
        ipintercept_t *ipint, ipintercept_t *modified) {

    openli_export_recv_t *expmsg;
    int changed = 0;
    int encodingchanged = 0;
    int useridentitychanged = 0;

    if (strcmp(ipint->username, modified->username) != 0
            || ipint->mobileident != modified->mobileident) {
        push_ipintercept_halt_to_threads(sync, ipint, 1);
        remove_intercept_from_user_intercept_list(&sync->userintercepts, ipint);

        free(ipint->username);
        ipint->username = modified->username;
        ipint->mobileident = modified->mobileident;
        modified->username = NULL;
        add_intercept_to_user_intercept_list(&sync->userintercepts, ipint);

        push_existing_user_sessions(sync, ipint);
        logger(LOG_INFO, "OpenLI: IP intercept %s has changed target, resuming interception for new target", ipint->common.liid);
        useridentitychanged = 1;
    }

    if (ipint->vendmirrorid != modified->vendmirrorid) {
        if (ipint->vendmirrorid != OPENLI_VENDOR_MIRROR_NONE) {
            remove_vendormirror_id(sync, ipint);
        }

        ipint->vendmirrorid = modified->vendmirrorid;
        if (ipint->vendmirrorid != OPENLI_VENDOR_MIRROR_NONE) {
            announce_vendormirror_id(sync, ipint);
        }
    }

    if (compare_ipcc_prefix_filters(ipint, modified) != 0) {
        char **tmp_cidrs;
        size_t tmp_count;
        openli_cc_prefix_filter_t *replace = NULL;

        tmp_count = ipint->cc_exclude_count;
        tmp_cidrs = ipint->cc_exclude_cidrs;

        ipint->cc_exclude_cidrs = modified->cc_exclude_cidrs;
        ipint->cc_exclude_count = modified->cc_exclude_count;

        modified->cc_exclude_cidrs = tmp_cidrs;
        modified->cc_exclude_count = tmp_count;

        if (ipint->cc_exclude_count == 0) {
            // tell collector local threads to remove the filter without
            // replacement
            if (ipint->cc_exclude_tries) {
                openli_cc_prefix_filter_release(ipint->cc_exclude_tries);
                ipint->cc_exclude_tries = NULL;
            }
            push_cc_exclude_withdraw(sync, ipint);
        } else {
            replace = construct_openli_cc_prefix_filter(ipint,
                    HASH_CNT(hh, (sync_sendq_t *)sync->glob->collector_queues));
            if (replace) {
                if (ipint->cc_exclude_tries) {
                    openli_cc_prefix_filter_release(ipint->cc_exclude_tries);
                }
                ipint->cc_exclude_tries = replace;
                push_cc_exclude_tries(sync, ipint);
            }
        }
    }

    update_intercept_time_event(&(sync->upcoming_intercept_events),
            ipint, &(ipint->common), &(modified->common));
    /* Note: this will replace the values in 'ipint' with the new ones
     * from 'modified' so don't panic that we haven't changed them
     * earlier in this method...
     */
    encodingchanged = update_modified_intercept_common(&(ipint->common),
            &(modified->common), OPENLI_INTERCEPT_TYPE_IP, &changed);

    pthread_rwlock_wrlock(sync->liid_agency_mutex);
    update_liid_to_agency_map(&(sync->liid_agency_map->map),
            ipint->common.liid_key, ipint->common.targetagency);
    pthread_rwlock_unlock(sync->liid_agency_mutex);

    if (ipint->accesstype != modified->accesstype) {
        ipint->accesstype = modified->accesstype;
        changed = 1;
    }

    if (encodingchanged) {
        expmsg = create_intercept_details_msg(&(ipint->common),
                OPENLI_INTERCEPT_TYPE_IP);
        expmsg->type = OPENLI_EXPORT_INTERCEPT_CHANGED;
        publish_openli_msg(sync->zmq_pubsocks[ipint->common.seqtrackerid],
                expmsg);
    }

    // announce to the x2x3 threads regardless of whether we have an active
    // XID now or not, otherwise they won't catch cases where the XIDs have
    // been removed for some reason...
    if (changed || useridentitychanged) {
        announce_xid(sync, ipint);
    }

    if (changed) {
        colsync_udp_sink_t *sink, *tmpsink;
        push_ipintercept_update_to_threads(sync, ipint, modified);
        pthread_mutex_lock(&(sync->glob->mutex));
        HASH_ITER(hh, sync->glob->udpsinks, sink, tmpsink) {
            if (sink->attached_liid &&
                    strcmp(ipint->common.liid, sink->attached_liid) == 0 &&
                    strcmp(ipint->common.authcc, sink->attached_authcc) == 0) {
                expmsg = create_intercept_details_msg(&(modified->common),
                        OPENLI_INTERCEPT_TYPE_IP);
                expmsg->type = OPENLI_EXPORT_INTERCEPT_CHANGED;
                expmsg->data.cept.username = strdup(ipint->username);
                expmsg->data.cept.accesstype = ipint->accesstype;

                publish_openli_msg(sink->zmq_control, expmsg);
            }
        }
        pthread_mutex_unlock(&(sync->glob->mutex));
    }

    free_single_ipintercept(modified);
    return 0;
}

static int modify_ipintercept(collector_sync_t *sync, uint8_t *intmsg,
        uint16_t msglen) {

    ipintercept_t *ipint, *modified;

    modified = calloc(1, sizeof(ipintercept_t));

    if (decode_ipintercept_modify(intmsg, msglen, modified) == -1) {
        if (sync->instruct_log) {
            logger(LOG_INFO,
                    "OpenLI: received invalid IP intercept modification from provisioner.");
        }
        return -1;
    }

    HASH_FIND(hh_liid, sync->ipintercepts, modified->common.liid_key,
            modified->common.liid_key_len, ipint);

    if (!ipint) {
        return insert_new_ipintercept(sync, modified);
    }

    return update_modified_intercept(sync, ipint, modified);
}

static int halt_ipintercept(collector_sync_t *sync, uint8_t *intmsg,
        uint16_t msglen) {

    ipintercept_t *ipint, *torem;

    torem = calloc(1, sizeof(ipintercept_t));

    if (decode_ipintercept_halt(intmsg, msglen, torem) == -1) {
        if (sync->instruct_log) {
            logger(LOG_INFO,
                    "OpenLI: received invalid IP intercept withdrawal from provisioner.");
        }
        free_single_ipintercept(torem);
        return -1;
    }

    HASH_FIND(hh_liid, sync->ipintercepts, torem->common.liid_key,
            torem->common.liid_key_len, ipint);

    if (!ipint) {
        logger(LOG_INFO,
                "OpenLI: tried to halt IP intercept %s but this was not present in the intercept map?", torem->common.liid);
        free_single_ipintercept(torem);
        return -1;
    }

    remove_ip_intercept(sync, ipint);
    free_single_ipintercept(torem);
    return 1;
}

void sync_drop_all_mediators(collector_sync_t *sync) {
    openli_export_recv_t *expmsg;
    size_t i;

    for (i = 0; i < sync->forwardcount; i++) {
        expmsg = (openli_export_recv_t *)calloc(1,
                sizeof(openli_export_recv_t));

        expmsg->type = OPENLI_EXPORT_DROP_ALL_MEDIATORS;
        expmsg->data.packet = NULL;
        publish_openli_msg(sync->zmq_fwdctrlsocks[i], expmsg);
    }
}

void sync_reconnect_all_mediators(collector_sync_t *sync) {
    openli_export_recv_t *expmsg;
    size_t i;

    for (i = 0; i < sync->forwardcount; i++) {
        expmsg = (openli_export_recv_t *)calloc(1,
                sizeof(openli_export_recv_t));

        expmsg->type = OPENLI_EXPORT_RECONNECT_ALL_MEDIATORS;
        expmsg->data.packet = NULL;
        publish_openli_msg(sync->zmq_fwdctrlsocks[i], expmsg);
    }
}

static int new_default_radius(collector_sync_t *sync, uint8_t *provmsg,
        uint16_t msglen) {

    default_radius_user_t *defrad, *found;

    defrad = (default_radius_user_t *)calloc(1, sizeof(default_radius_user_t));

    if (decode_default_radius_announcement(provmsg, msglen, defrad) == -1) {
        if (sync->instruct_log) {
            logger(LOG_INFO,
                    "OpenLI: received invalid default RADIUS username from provisioner.");
        }
        free(defrad);
        return -1;
    }

    HASH_FIND(hh, sync->defaultradiususers, defrad->name, defrad->namelen,
            found);

    if (found) {
        found->awaitingconfirm = 0;
        free(defrad->name);
        free(defrad);
        return 0;
    }

    HASH_ADD_KEYPTR(hh, sync->defaultradiususers, defrad->name, defrad->namelen,
            defrad);
    logger(LOG_INFO, "OpenLI: added %s to list of default RADIUS usernames.",
            defrad->name);
    return 1;
}

static inline int remove_default_radius(collector_sync_t *sync,
        default_radius_user_t *defrad) {

    if (!defrad) {
        return 0;
    }

    HASH_DELETE(hh, sync->defaultradiususers, defrad);
    logger(LOG_INFO,
            "OpenLI: removed %s from list of default RADIUS usernames.",
            defrad->name);
    free(defrad->name);
    free(defrad);

    return 1;
}

static int withdraw_default_radius(collector_sync_t *sync, uint8_t *provmsg,
        uint16_t msglen) {

    default_radius_user_t defrad, *found;

    if (decode_default_radius_announcement(provmsg, msglen, &defrad) == -1) {
        if (sync->instruct_log) {
            logger(LOG_INFO,
                    "OpenLI: received invalid default RADIUS username from provisioner.");
        }
        return -1;
    }

    if (!defrad.name) {
        return -1;
    }

    HASH_FIND(hh, sync->defaultradiususers, defrad.name, defrad.namelen,
            found);
    if (found) {
        remove_default_radius(sync, found);
    }
    free(defrad.name);

    return 1;
}

void remove_x2x3_from_sync(collector_sync_t *sync, char *identifier,
        pthread_t threadid) {
    x_input_sync_t *found;
    openli_export_recv_t *msg;
    openli_yaml_config_object_t remobj;
    openli_yaml_config_pending_updates_t *pending=&(sync->glob->configupdates);

    HASH_FIND(hh, sync->x2x3_queues, identifier, strlen(identifier), found);
    if (!found) {
        /* we don't have a PUSH ZMQ for this identifier */
        return;
    }

    msg = calloc(1, sizeof(openli_export_recv_t));
    msg->type = OPENLI_EXPORT_HALT;
    msg->data.haltinfo = NULL;

    if (zmq_send(found->zmq_socket, &msg, sizeof(msg), 0) < 0) {
        logger(LOG_INFO,
                "OpenLI: failed to send HALT message to X2/X3 thread %s: %s",
                found->identifier, strerror(errno));
        if (threadid != 0) {
            pthread_cancel(threadid);
        }
    }

    HASH_DELETE(hh, sync->x2x3_queues, found);
    zmq_close(found->zmq_socket);

    remobj.field_count = 2;
    remobj.fields = calloc(2, sizeof(openli_yaml_config_object_field_t));
    remobj.fields[0].key = strdup("listenaddr");
    remobj.fields[0].value = strdup(found->listenaddr);
    remobj.fields[0].is_string = false;
    remobj.fields[1].key = strdup("listenport");
    remobj.fields[1].value = strdup(found->listenport);
    remobj.fields[1].is_string = false;

    pthread_mutex_lock(sync->glob->configupdate_mutex);
    prepare_new_openli_yaml_config_update(pending);
    generate_array_remove_object_openli_yaml_config_update(
            &(pending->updates[pending->update_count]),
            "x2x3inputs", &remobj);
    pending->update_count ++;

    __atomic_store_n(&config_write_required, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(sync->glob->configupdate_mutex);

    if (found->listenaddr) free(found->listenaddr);
    if (found->listenport) free(found->listenport);
    free(found->identifier);
    free(found);
    destroy_openli_yaml_config_array_object(&remobj);
}

static int withdraw_collector_udp_sink(collector_sync_t *sync, uint8_t *provmsg,
        uint16_t msglen) {

    char *ipaddr = NULL, *port = NULL, *ident = NULL;
    openli_yaml_config_object_t remobj;
    openli_yaml_config_pending_updates_t *pending=&(sync->glob->configupdates);
    uint64_t ts;
    int ret = 0;
    colsync_udp_sink_t *sink;
    char fullid[2048];

    if (decode_udp_sink(provmsg, msglen, &ipaddr, &port, &ident, &ts) < 0) {
        if (sync->instruct_log) {
            logger(LOG_INFO,
                    "OpenLI: received invalid UDP sink from provisioner for withdrawal.");
        }
        ret = -1;
        goto endsinkrem;
    }

    if (ipaddr == NULL || port == NULL || ident == NULL) {
        ret = 0;
        goto endsinkrem;
    }

    remobj.fields = calloc(2, sizeof(openli_yaml_config_object_field_t));
    remobj.fields[0].key = strdup("listenaddr");
    remobj.fields[0].value = strdup(ipaddr);
    remobj.fields[0].is_string = false;
    remobj.fields[1].key = strdup("listenport");
    remobj.fields[1].value = strdup(port);
    remobj.fields[1].is_string = false;
    remobj.field_count = 2;
    snprintf(fullid, 2048, "%s,%s,%s", ident, ipaddr, port);

    pthread_mutex_lock(&(sync->glob->mutex));
    HASH_FIND(hh, sync->glob->udpsinks, fullid, strlen(fullid), sink);
    if (sink) {
        if (sink->attached_liid) {
            ipintercept_t *ipint;
            create_unused_udpsink_mapping_from_sink(sync, sink);
            ipint = find_ipintercept_by_liid_authcc(sync, sink->attached_liid,
                    sink->attached_authcc);
            if (ipint) {
                create_ipiri_job_from_vendor(sync, ipint, sink->cin,
                        OPENLI_IPIRI_ENDWHILEACTIVE);
            }
            halt_udp_sink_thread(sink);
        }
        HASH_DELETE(hh, sync->glob->udpsinks, sink);
        destroy_colsync_udp_sink(sink);
    }

    pthread_mutex_unlock(&(sync->glob->mutex));

    pthread_mutex_lock(sync->glob->configupdate_mutex);
    prepare_new_openli_yaml_config_update(pending);
    generate_array_remove_object_openli_yaml_config_update(
            &(pending->updates[pending->update_count]),
            "udpsinks", &remobj);
    pending->update_count ++;

    __atomic_store_n(&config_write_required, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(sync->glob->configupdate_mutex);
    ret = 1;

endsinkrem:
    if (ipaddr) free(ipaddr);
    if (port) free(port);
    if (ident) free(ident);
    destroy_openli_yaml_config_array_object(&remobj);
    return ret;
}

static int new_collector_udp_sink(collector_sync_t *sync, uint8_t *provmsg,
        uint16_t msglen) {

    char *ipaddr = NULL, *port = NULL, *ident = NULL;
    uint64_t ts;
    int ret = 0;
    colsync_udp_sink_t *sink;
    char fullid[2048];
    saved_udpsink_mapping_t *map;

    openli_yaml_config_object_t newobj;
    openli_yaml_config_pending_updates_t *pending=&(sync->glob->configupdates);

    if (decode_udp_sink(provmsg, msglen, &ipaddr, &port, &ident, &ts) < 0) {
        if (sync->instruct_log) {
            logger(LOG_INFO,
                    "OpenLI: received invalid UDP sink announcement from provisioner.");
        }
        ret = -1;
        goto endudpsink;
    }

    if (ipaddr == NULL || port == NULL || ident == NULL) {
        ret = 0;
        goto endudpsink;
    }

    newobj.fields = calloc(2, sizeof(openli_yaml_config_object_field_t));
    newobj.fields[0].key = strdup("listenaddr");
    newobj.fields[0].value = strdup(ipaddr);
    newobj.fields[0].is_string = false;
    newobj.fields[1].key = strdup("listenport");
    newobj.fields[1].value = strdup(port);
    newobj.fields[1].is_string = false;
    newobj.field_count = 2;

    snprintf(fullid, 2048, "%s,%s,%s", ident, ipaddr, port);

    pthread_mutex_lock(&(sync->glob->mutex));
    HASH_FIND(hh, sync->glob->udpsinks, fullid, strlen(fullid), sink);
    if (!sink) {
        sink = calloc(1, sizeof(colsync_udp_sink_t));
        sink->listenport = strdup(port);
        sink->listenaddr = strdup(ipaddr);
        sink->identifier = strdup(ident);
        sink->key = strdup(fullid);

        HASH_ADD_KEYPTR(hh, sync->glob->udpsinks, sink->key,
                strlen(sink->key), sink);
        HASH_FIND(hh, sync->unavailable_udpsinks, sink->key, strlen(sink->key),
                map);
        if (map) {
            if (create_udp_sink_thread(sync, sink, map->config) >= 0) {
                HASH_DELETE(hh, sync->unavailable_udpsinks, map);
                clean_intercept_udp_sink(map->config);
                free(map->config);
                free(map->key);
                free(map);
            }
        }
    }
    pthread_mutex_unlock(&(sync->glob->mutex));

    pthread_mutex_lock(sync->glob->configupdate_mutex);
    prepare_new_openli_yaml_config_update(pending);
    generate_array_object_append_openli_yaml_config_update(
            &(pending->updates[pending->update_count]),
            "udpsinks", &newobj, 1, true);
    pending->update_count ++;

    __atomic_store_n(&config_write_required, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(sync->glob->configupdate_mutex);
    ret = 1;

endudpsink:
    if (ipaddr) free(ipaddr);
    if (port) free(port);
    if (ident) free(ident);
    destroy_openli_yaml_config_array_object(&newobj);
    return ret;
}

static int new_x2x3_listener(collector_sync_t *sync, uint8_t *provmsg,
        uint16_t msglen) {

    char *ipaddr = NULL, *port = NULL;
    uint64_t ts;
    uint8_t isactive;
    char identifier[1024];
    x_input_t *xinp;
    openli_yaml_config_object_t newobj;
    openli_yaml_config_pending_updates_t *pending=&(sync->glob->configupdates);

    if (decode_x2x3_listener(provmsg, msglen, &ipaddr, &port, &ts,
            &isactive) < 0) {
        if (sync->instruct_log) {
            logger(LOG_INFO,
                    "OpenLI: received invalid X2X3 listener announcement from provisioner.");
        }
        return -1;
    }

    if (ipaddr == NULL || port == NULL) {
        return 0;
    }

    newobj.fields = calloc(2, sizeof(openli_yaml_config_object_field_t));
    newobj.fields[0].key = strdup("listenaddr");
    newobj.fields[0].value = strdup(ipaddr);
    newobj.fields[0].is_string = false;
    newobj.fields[1].key = strdup("listenport");
    newobj.fields[1].value = strdup(port);
    newobj.fields[1].is_string = false;
    newobj.field_count = 2;

    snprintf(identifier, 1024, "%s-%s", ipaddr, port);
    add_x2x3_to_sync(sync, identifier, ipaddr, port);

    // we also need to add this to glob_xinputs so that the config
    // file will get updated properly
    pthread_rwlock_wrlock(sync->xinput_mutex);
    HASH_FIND(hh, *(sync->glob_xinputs), identifier, strlen(identifier), xinp);
    if (!xinp) {
        xinp = calloc(1, sizeof(x_input_t));
        xinp->listenport = strdup(port);
        xinp->listenaddr = strdup(ipaddr);
        xinp->identifier = strdup(identifier);
        xinp->use_tls = 1;

        // the collector main thread should start the listener thread
        // automatically
        HASH_ADD_KEYPTR(hh, *(sync->glob_xinputs), xinp->identifier,
                strlen(xinp->identifier), xinp);
    }
    pthread_rwlock_unlock(sync->xinput_mutex);

    pthread_mutex_lock(sync->glob->configupdate_mutex);
    prepare_new_openli_yaml_config_update(pending);
    generate_array_object_append_openli_yaml_config_update(
            &(pending->updates[pending->update_count]),
            "x2x3inputs", &newobj, 1, true);
    pending->update_count ++;

    __atomic_store_n(&config_write_required, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(sync->glob->configupdate_mutex);
    free(ipaddr);
    free(port);
    destroy_openli_yaml_config_array_object(&newobj);
    return 1;
}

static int withdraw_x2x3_listener(collector_sync_t *sync, uint8_t *provmsg,
        uint16_t msglen) {

    char *ipaddr = NULL, *port = NULL;
    uint64_t ts;
    uint8_t isactive;
    char identifier[1024];
    x_input_t *xinp;
    openli_yaml_config_object_t remobj;
    openli_yaml_config_pending_updates_t *pending=&(sync->glob->configupdates);

    if (decode_x2x3_listener(provmsg, msglen, &ipaddr, &port, &ts,
            &isactive) < 0) {
        if (sync->instruct_log) {
            logger(LOG_INFO,
                    "OpenLI: received invalid X2X3 listener from provisioner for withdrawal.");
        }
        return -1;
    }

    if (ipaddr == NULL || port == NULL) {
        return 0;
    }
    snprintf(identifier, 1024, "%s-%s", ipaddr, port);
    remobj.fields = calloc(2, sizeof(openli_yaml_config_object_field_t));
    remobj.fields[0].key = strdup("listenaddr");
    remobj.fields[0].value = strdup(ipaddr);
    remobj.fields[0].is_string = false;
    remobj.fields[1].key = strdup("listenport");
    remobj.fields[1].value = strdup(port);
    remobj.fields[1].is_string = false;
    remobj.field_count = 2;
    free(ipaddr);
    free(port);
    remove_x2x3_from_sync(sync, identifier, 0);

    // we also need to remove this from glob_xinputs so that the config
    // file will get updated properly
    pthread_rwlock_wrlock(sync->xinput_mutex);
    HASH_FIND(hh, *(sync->glob_xinputs), identifier, strlen(identifier), xinp);
    if (xinp) {
        HASH_DELETE(hh, *(sync->glob_xinputs), xinp);
        if (xinp->threadid != 0) {
            pthread_join(xinp->threadid, NULL);
        }
        destroy_x_input(xinp);
    }
    pthread_rwlock_unlock(sync->xinput_mutex);

    pthread_mutex_lock(sync->glob->configupdate_mutex);
    prepare_new_openli_yaml_config_update(pending);
    generate_array_remove_object_openli_yaml_config_update(
            &(pending->updates[pending->update_count]),
            "x2x3inputs", &remobj);
    pending->update_count ++;

    __atomic_store_n(&config_write_required, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(sync->glob->configupdate_mutex);
    return 1;
}

static int new_ipintercept(collector_sync_t *sync, uint8_t *intmsg,
        uint16_t msglen) {

    ipintercept_t *cept, *x;

    cept = (ipintercept_t *)malloc(sizeof(ipintercept_t));
    if (decode_ipintercept_start(intmsg, msglen, cept) == -1) {
        if (sync->instruct_log) {
            logger(LOG_INFO,
                    "OpenLI: received invalid IP intercept from provisioner.");
        }
        free(cept);
        return -1;
    }

    /* Check if we already have this intercept */
    HASH_FIND(hh_liid, sync->ipintercepts, cept->common.liid_key,
            cept->common.liid_key_len, x);

    if (x) {
        /* Duplicate LIID */

        /* OpenLI-internal fields that could change value
         * if the provisioner was restarted.
         */
        if (x->username && cept->username) {
            if (strcmp(x->username, cept->username) != 0) {
                logger(LOG_INFO,
                        "OpenLI: duplicate IP ID %s seen, but targets are different.",
                        x->common.liid);
            }
        }

        if (cept->vendmirrorid != x->vendmirrorid) {
            logger(LOG_INFO,
                    "OpenLI: duplicate IP ID %s seen, but Vendor Mirroring intercept IDs are different (was %u, now %u).",
                    x->common.liid, x->vendmirrorid, cept->vendmirrorid);
        }

        if (cept->accesstype != x->accesstype) {
            logger(LOG_INFO,
                "OpenLI: duplicate IP ID %s seen, but access type has changed to %s.", x->common.liid, accesstype_to_string(cept->accesstype));
        /* Only affects IRIs so don't need to modify collector threads */
            x->accesstype = cept->accesstype;
        }

        x->awaitingconfirm = 0;
        return update_modified_intercept(sync, x, cept);
    }

    return insert_new_ipintercept(sync, cept);
}

static void disable_unconfirmed_intercepts(collector_sync_t *sync) {
    coreserver_t *cs, *tmp3;
    ipintercept_t *ipint, *tmp;
    static_ipranges_t *ipr, *tmpr;
    default_radius_user_t *defrad, *tmprad;

    HASH_ITER(hh_liid, sync->ipintercepts, ipint, tmp) {

        if (ipint->awaitingconfirm) {

            /* Tell every collector thread to stop intercepting traffic for
             * the IPs associated with this target. */
            remove_ip_intercept(sync, ipint);
        } else {
            /* Deal with any unconfirmed static IP ranges */
            HASH_ITER(hh, ipint->statics, ipr, tmpr) {
                if (ipr->awaitingconfirm) {
                    remove_staticiprange(sync, ipr);
                }
            }
        }
    }

    /* Also remove any unconfirmed core servers */
    HASH_ITER(hh, sync->coreservers, cs, tmp3) {
        if (cs->awaitingconfirm) {
            push_coreserver_msg(sync, cs, OPENLI_PUSH_REMOVE_CORESERVER);
            logger(LOG_INFO,
                    "OpenLI: collector has removed %s from its %s core server list.",
                    cs->serverkey, coreserver_type_to_string(cs->servertype));
            HASH_DELETE(hh, sync->coreservers, cs);
            free_single_coreserver(cs);
        }
    }

    HASH_ITER(hh, sync->defaultradiususers, defrad, tmprad) {
        if (defrad->awaitingconfirm) {
            remove_default_radius(sync, defrad);
        }
    }
}

static int recv_from_provisioner(collector_sync_t *sync) {
    int ret = 0;
    uint8_t *provmsg;
    uint16_t msglen = 0;
    uint64_t intid = 0;
    static_ipranges_t *ipr;
    openli_proto_msgtype_t msgtype;

    do {
        msgtype = receive_net_buffer(sync->incoming, &provmsg, &msglen, &intid);
        if (msgtype < 0) {
            if (sync->instruct_log) {
                nb_log_receive_error(msgtype);
                logger(LOG_INFO, "OpenLI collector: error receiving message from provisioner.");
            }
            return -1;
        }

        switch(msgtype) {
            case OPENLI_PROTO_DISCONNECT:
                return -1;
            case OPENLI_PROTO_NO_MESSAGE:
                break;
            case OPENLI_PROTO_SSL_REQUIRED:
                logger(LOG_INFO, "OpenLI collector: provisioner requested that we connect using SSL. Disconnecting.");
                return -2;
            case OPENLI_PROTO_DISCONNECT_MEDIATORS:
                sync_drop_all_mediators(sync);
                ret = 1;
                break;
            case OPENLI_PROTO_ANNOUNCE_MEDIATOR:
                ret = new_mediator(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_WITHDRAW_MEDIATOR:
                ret = remove_mediator(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_START_IPINTERCEPT:
                ret = new_ipintercept(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                ret = forward_provmsg_to_workers(sync->zmq_gtpsocks,
                        sync->gtpcount, provmsg, msglen, msgtype, "GTP");
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_ADD_INTERCEPT_UDPSINK:
                ret = sync_new_intercept_udpsink(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_REMOVE_INTERCEPT_UDPSINK:
                ret = sync_remove_intercept_udpsink(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_MODIFY_INTERCEPT_UDPSINK:
                ret = sync_modify_intercept_udpsink(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_ADD_STATICIPS:
                ret = new_staticiprange(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_MODIFY_STATICIPS:
                ipr = (static_ipranges_t *)malloc(sizeof(static_ipranges_t));

                if (decode_staticip_modify(provmsg, msglen, ipr) == -1) {
                    if (sync->instruct_log) {
                        logger(LOG_INFO,
                            "OpenLI: received invalid static IP range from provisioner for removal.");
                    }
                    free(ipr);
                    return -1;
                }
                ret = modify_staticiprange(sync, ipr);
                if (ret == -1) {
                    return -1;
                }
                free_single_staticiprange(ipr);
                break;
            case OPENLI_PROTO_REMOVE_STATICIPS:
                ipr = (static_ipranges_t *)malloc(sizeof(static_ipranges_t));

                if (decode_staticip_removal(provmsg, msglen, ipr) == -1) {
                    if (sync->instruct_log) {
                        logger(LOG_INFO,
                            "OpenLI: received invalid static IP range from provisioner for removal.");
                    }
                    free(ipr);
                    return -1;
                }
                ret = remove_staticiprange(sync, ipr);
                if (ret == -1) {
                    return -1;
                }
                free_single_staticiprange(ipr);
                break;
            case OPENLI_PROTO_HALT_IPINTERCEPT:
                ret = halt_ipintercept(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                ret = forward_provmsg_to_workers(sync->zmq_gtpsocks,
                        sync->gtpcount, provmsg, msglen, msgtype, "GTP");
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_ANNOUNCE_DEFAULT_RADIUS:
                ret = new_default_radius(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_WITHDRAW_DEFAULT_RADIUS:
                ret = withdraw_default_radius(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_ANNOUNCE_CORESERVER:
                ret = forward_new_coreserver(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_WITHDRAW_CORESERVER:
                ret = forward_remove_coreserver(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_WITHDRAW_X2X3LISTENER:
                ret = withdraw_x2x3_listener(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_ANNOUNCE_X2X3LISTENER:
                ret = new_x2x3_listener(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_ADD_COLLECTOR_UDPSINK:
                ret = new_collector_udp_sink(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_REMOVE_COLLECTOR_UDPSINK:
                ret = withdraw_collector_udp_sink(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;

            case OPENLI_PROTO_MODIFY_IPINTERCEPT:
                ret = modify_ipintercept(sync, provmsg, msglen);
                if (ret < 0) {
                    return -1;
                }
                ret = forward_provmsg_to_workers(sync->zmq_gtpsocks,
                        sync->gtpcount, provmsg, msglen, msgtype, "GTP");
                if (ret == -1) {
                    return -1;
                }
                break;

            case OPENLI_PROTO_START_VOIPINTERCEPT:
            case OPENLI_PROTO_HALT_VOIPINTERCEPT:
            case OPENLI_PROTO_MODIFY_VOIPINTERCEPT:
                x2x3_sync_voipintercept(sync, provmsg, msglen, msgtype);
                __attribute__ ((fallthrough));

            case OPENLI_PROTO_ANNOUNCE_SIP_TARGET:
            case OPENLI_PROTO_WITHDRAW_SIP_TARGET:
                ret = forward_provmsg_to_workers(sync->zmq_sipsocks,
                        sync->sipcount, provmsg, msglen, msgtype, "SIP");
                if (ret == -1) {
                    return -1;
                }
                ret = forward_provmsg_to_workers(sync->zmq_sctpsocks,
                        sync->sctpcount, provmsg, msglen, msgtype, "SCTP");
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_NOMORE_INTERCEPTS:
                disable_unconfirmed_intercepts(sync);
                ret = forward_provmsg_to_workers(sync->zmq_emailsocks,
                        sync->emailcount, provmsg, msglen, msgtype, "email");
                if (ret == -1) {
                    return -1;
                }
                ret = forward_provmsg_to_workers(sync->zmq_gtpsocks,
                        sync->gtpcount, provmsg, msglen, msgtype, "GTP");
                if (ret == -1) {
                    return -1;
                }
                ret = forward_provmsg_to_workers(sync->zmq_sctpsocks,
                        sync->sctpcount, provmsg, msglen, msgtype, "SCTP");
                if (ret == -1) {
                    return -1;
                }
                ret = forward_provmsg_to_workers(sync->zmq_sipsocks,
                        sync->sipcount, provmsg, msglen, msgtype, "SIP");
                if (ret == -1) {
                    return -1;
                }
                break;

            case OPENLI_PROTO_START_EMAILINTERCEPT:
            case OPENLI_PROTO_HALT_EMAILINTERCEPT:
            case OPENLI_PROTO_MODIFY_EMAILINTERCEPT:
                update_liid_mapping_from_email_intercept(sync, provmsg,
                        msglen, msgtype);
                __attribute__ ((fallthrough));

            case OPENLI_PROTO_ANNOUNCE_EMAIL_TARGET:
            case OPENLI_PROTO_WITHDRAW_EMAIL_TARGET:
            case OPENLI_PROTO_ANNOUNCE_DEFAULT_EMAIL_COMPRESSION:
                ret = forward_provmsg_to_workers(sync->zmq_emailsocks,
                        sync->emailcount, provmsg, msglen, msgtype, "email");
                if (ret == -1) {
                    return -1;
                }
                break;

            case OPENLI_PROTO_UPDATE_COMPONENT_CONFIG:
                ret = update_collector_global_config(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_INTEGRITY_SIGNATURE_KEY:
                ret = update_ics_signing_key(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_ANNOUNCE_LEA_DIGEST:
                ret = update_digest_config(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_WITHDRAW_LEA:
                ret = handle_lea_withdrawal(sync, provmsg, msglen);
                if (ret == -1) {
                    return -1;
                }
                break;
            default:
                if (sync->instruct_log) {
                    logger(LOG_INFO, "Received unexpected message of type %d from provisioner.", msgtype);
                    return -1;
                }
        }

    } while (msgtype != OPENLI_PROTO_NO_MESSAGE);

    if (ret == 1 && sync->instruct_log == 0) {
        logger(LOG_INFO, "Successfully connected to a legit OpenLI provisioner");
        sync->instruct_log = 1;
    }
    if (ret == 1) {
        sync->instruct_fail = 0;
    }

    return 1;
}

int sync_connect_provisioner(collector_sync_t *sync, SSL_CTX *ctx) {

    int sockfd;

    pthread_rwlock_rdlock(sync->info_mutex);
    sockfd = connect_socket(sync->info->provisionerip,
            sync->info->provisionerport, sync->instruct_fail, 1);
    pthread_rwlock_unlock(sync->info_mutex);

    if (sockfd == -1) {
        sync->instruct_log = 0;
        sync->instruct_fail = 1;
        return 0;
    }

    if (sockfd == 0) {
        sync->instruct_fail = 1;
        return 0;
    }

    if (ctx != NULL){
        fd_set_block(sockfd);
        //collector cannt do anything untill it has instructions from provisioner so blocking is fine

        if (sync->ssl) {
            SSL_free(sync->ssl);
        }
        sync->ssl = SSL_new(ctx);
        SSL_set_fd(sync->ssl, sockfd);
        SSL_set_connect_state(sync->ssl); //set client mode
        int errr = SSL_do_handshake(sync->ssl);

        fd_set_nonblock(sockfd);
        if ((errr) <= 0 ){
            if (sync->instruct_fail == 0) {
                logger(LOG_INFO, "OpenLI: SSL handshake to provisioner failed");
            }
            SSL_free(sync->ssl);
            sync->ssl = NULL;
            sync->instruct_fail = 1;
            close(sockfd);
            return 0;
        }

        logger(LOG_DEBUG, "OpenLI: SSL Handshake to provisioner finished");
    }
    else {
        sync->ssl = NULL;
    }

    sync->instruct_fd = sockfd;

    assert(sync->outgoing == NULL && sync->incoming == NULL);

    sync->outgoing = create_net_buffer(NETBUF_SEND, sync->instruct_fd, sync->ssl);
    sync->incoming = create_net_buffer(NETBUF_RECV, sync->instruct_fd, sync->ssl);

    sync->instruct_events = ZMQ_POLLIN | ZMQ_POLLOUT | ZMQ_POLLERR;
    return sync_thread_send_provisioner_auth(sync);
}

static inline void touch_all_coreservers(coreserver_t *servers) {
    coreserver_t *cs, *tmp;

    HASH_ITER(hh, servers, cs, tmp) {
        cs->awaitingconfirm = 1;
    }
}

static inline void touch_all_defaultradius(default_radius_user_t *radusers) {
    default_radius_user_t *def, *tmp;

    HASH_ITER(hh, radusers, def, tmp) {
        def->awaitingconfirm = 1;
    }
}

static inline void touch_all_intercepts(ipintercept_t *intlist) {
    ipintercept_t *ipint, *tmp;
    static_ipranges_t *ipr, *tmpr;

    /* Set all intercepts to be "awaiting confirmation", i.e. if the
     * provisioner doesn't announce them in its initial batch of
     * intercepts then they are to be halted.
     */
    HASH_ITER(hh_liid, intlist, ipint, tmp) {
        ipint->awaitingconfirm = 1;
        HASH_ITER(hh, ipint->statics, ipr, tmpr) {
            ipr->awaitingconfirm = 1;
        }
    }
}

void sync_disconnect_provisioner(collector_sync_t *sync, uint8_t dropmeds) {

    openli_export_recv_t *expmsg;
    size_t i;

    destroy_net_buffer(sync->outgoing, NULL);
    destroy_net_buffer(sync->incoming, NULL);

    sync->outgoing = NULL;
    sync->incoming = NULL;

    if (sync->instruct_fd != -1) {
        if (sync->instruct_log) {
            logger(LOG_INFO, "OpenLI: collector is disconnecting from provisioner fd %d", sync->instruct_fd);
        }
        close(sync->instruct_fd);
        sync->instruct_fd = -1;
        sync->instruct_log = 0;
    }

    /* Leave all intercepts running, but require them to be confirmed
     * as active when we reconnect to the provisioner.
     */
    touch_all_intercepts(sync->ipintercepts);
    touch_all_coreservers(sync->coreservers);
    touch_all_defaultradius(sync->defaultradiususers);

    /* Tell other sync thread to flag its intercepts too */
    forward_provmsg_to_workers(sync->zmq_emailsocks, sync->emailcount,
            NULL, 0, OPENLI_PROTO_DISCONNECT, "email");
    forward_provmsg_to_workers(sync->zmq_gtpsocks, sync->gtpcount,
            NULL, 0, OPENLI_PROTO_DISCONNECT, "GTP");
    forward_provmsg_to_workers(sync->zmq_sctpsocks, sync->sctpcount,
            NULL, 0, OPENLI_PROTO_DISCONNECT, "SCTP");
    forward_provmsg_to_workers(sync->zmq_sipsocks, sync->sipcount,
            NULL, 0, OPENLI_PROTO_DISCONNECT, "SIP");

    /* Same with mediators -- keep exporting to them, but flag them to be
     * disconnected if they are not announced after we reconnect. */
    if (dropmeds) {
        sync_reconnect_all_mediators(sync);
    } else {
        for ( i = 0; i < sync->forwardcount; i++) {
            expmsg = (openli_export_recv_t *)calloc(1,
                    sizeof(openli_export_recv_t));
            expmsg->type = OPENLI_EXPORT_FLAG_MEDIATORS;
            expmsg->data.packet = NULL;

            publish_openli_msg(sync->zmq_fwdctrlsocks[i], expmsg);
        }
    }

}

static void push_all_active_intercepts(collector_sync_t *sync,
        libtrace_message_queue_t *q) {

    ipintercept_t *orig, *tmp;
    internet_user_t *user;
    access_session_t *sess, *tmp2;
    static_ipranges_t *ipr, *tmpr;

    HASH_ITER(hh_liid, sync->ipintercepts, orig, tmp) {
        /* Do we have a valid user that matches the target username? */
        if (orig->username != NULL) {
            user = lookup_user_by_intercept(sync->allusers, orig);
            if (user) {
                HASH_ITER(hh, user->sessions, sess, tmp2) {
                    push_session_ips_to_collector_queue(q, orig, sess);
                }
            }
        }
        if (orig->vendmirrorid != OPENLI_VENDOR_MIRROR_NONE) {
            push_single_vendmirrorid(q, orig, OPENLI_PUSH_VENDMIRROR_INTERCEPT);
        }
        if (orig->common.xid_count > 0) {
            announce_xid(sync, orig);
        }

        HASH_ITER(hh, orig->statics, ipr, tmpr) {
            push_static_iprange_to_collectors(q, orig, ipr);
        }
    }
}

static int remove_ip_to_session_mapping(collector_sync_t *sync,
        access_session_t *sess) {

    ip_to_session_t *mapping;
    int i, j, errs = 0, nullsess = 0;

    if (!sess->ips_mapped) {
        return 0;
    }

    for (i = 0; i < sess->sessipcount; i++) {
        nullsess = 0;

        if (sess->sessionips[i].ipfamily == 0) {
            continue;
        }

        HASH_FIND(hh, sync->activeips, &(sess->sessionips[i]),
                sizeof(internetaccess_ip_t), mapping);

        if (!mapping) {
            continue;
        }

        for (j = 0; j < mapping->sessioncount; j++) {
            if (mapping->session[j] == NULL) {
                nullsess ++;
                continue;
            }

            /* should be ok to compare pointers, right? */
            if (mapping->session[j] == sess) {
                mapping->session[j] = NULL;
                mapping->owner[j] = NULL;
                nullsess ++;
            }
        }

        if (nullsess == mapping->sessioncount) {
            /* all sessions relating to this IP have been removed, so we
             * can free the mapping object */
            HASH_DELETE(hh, sync->activeips, mapping);
            free(mapping->session);
            free(mapping->owner);
            free(mapping);
        }
    }
    if (errs == 0) {
        return 0;
    }
    return -1;
}

static inline int report_silent_logoffs(collector_sync_t *sync,
        ip_to_session_t *prev) {

    user_intercept_list_t *prevuser;
    ipintercept_t *ipint, *tmp;
    int i;
    char ipstr[128];

    for (i = 0; i < prev->sessioncount; i++) {

        /* Check for silent-logoff scenario */
        if (prev->owner[i] == NULL || prev->session[i] == NULL) {
            continue;
        }
        HASH_FIND(hh, sync->userintercepts, prev->owner[i]->userid,
                strlen(prev->owner[i]->userid), prevuser);
        if (prevuser) {

            logger(LOG_INFO,
                    "OpenLI: detected silent owner change for IP %s",
                    sockaddr_to_string(
                        (struct sockaddr *)&(prev->ip.assignedip),
                        ipstr, 128));
            HASH_ITER(hh_user, prevuser->intlist, ipint, tmp) {
                create_iri_from_session(sync,
                        prev->session[i],
                        ipint, OPENLI_IPIRI_SILENTLOGOFF);
                push_session_update_to_threads(sync->glob->collector_queues,
                        prev->session[i], ipint, OPENLI_PUSH_HALT_IPINTERCEPT);
            }
        }

        if (remove_session_ip(prev->session[i], &(prev->ip)) == 1) {
            HASH_DELETE(hh, prev->owner[i]->sessions, prev->session[i]);
            free_single_session(prev->session[i]);
            prev->session[i] = NULL;
        }
    }
    HASH_DELETE(hh, sync->activeips, prev);
    free(prev->session);
    free(prev->owner);
    free(prev);
    return 1;
}

static int add_ip_to_session_mapping(collector_sync_t *sync,
        access_session_t *sess, internet_user_t *iuser) {

    int i, j, replaced = 0;
    ip_to_session_t *prev;

    prev = NULL;
    ip_to_session_t *newmap;

    if (sess->sessipcount == 0) {
        logger(LOG_INFO, "OpenLI: called add_ip_to_session_mapping() but no IP has been assigned for this session.");
        return -1;
    }

    for (i = 0; i < sess->sessipcount; i++) {
        HASH_FIND(hh, sync->activeips, &(sess->sessionips[i]),
                sizeof(internetaccess_ip_t), prev);

        if (prev && prev->cin == sess->cin) {
            int already = 0;
            for (j = 0; j < prev->sessioncount; j++) {
                if (prev->session[j] == sess) {
                    already = 1;
                    break;
                }
            }

            /* This IP->session mapping is already known (somehow?),
             * don't insert it twice because that can cause issues
             * if we have to do a silent-logoff later on */
            if (already) {
                continue;
            }

            prev->session = realloc(prev->session,
                    (prev->sessioncount + 1) * sizeof(access_session_t *));
            prev->owner = realloc(prev->owner,
                    (prev->sessioncount + 1) * sizeof(internet_user_t *));
            prev->session[prev->sessioncount] = sess;
            prev->owner[prev->sessioncount] = iuser;
            prev->sessioncount ++;
            continue;
        } else if (prev) {
            replaced += report_silent_logoffs(sync, prev);
            /* fall through to replace prev with a new entry */
        }

        newmap = (ip_to_session_t *)malloc(sizeof(ip_to_session_t));
        newmap->ip = sess->sessionips[i];
        newmap->sessioncount = 1;
        newmap->session = calloc(1, sizeof(access_session_t *));
        newmap->owner = calloc(1, sizeof(internet_user_t *));
        newmap->cin = sess->cin;

        newmap->session[0] = sess;
        newmap->owner[0] = iuser;


        HASH_ADD_KEYPTR(hh, sync->activeips, &newmap->ip,
                sizeof(internetaccess_ip_t), newmap);

    }
    return replaced;
}

static inline internet_user_t *lookup_userid(collector_sync_t *sync,
        user_identity_t *userid) {

    internet_user_t *iuser;

    iuser = lookup_user_by_identity(sync->allusers, userid);
    if (iuser == NULL) {
        iuser = (internet_user_t *)malloc(sizeof(internet_user_t));

        if (!iuser) {
            logger(LOG_INFO, "OpenLI: unable to allocate memory for new Internet user");
            return NULL;
        }
        iuser->userid = NULL;
        iuser->sessions = NULL;

        add_userid_to_allusers_map(&(sync->allusers), iuser, userid);
    }
    return iuser;
}

static inline int identity_match_intercept(ipintercept_t *ipint,
        user_identity_t *uid) {

    /* If the user has specifically said that the intercept target can
     * not be identified using the username, then matching against the
     * username is not allowed */

    if (uid->method == USER_IDENT_RADIUS_USERNAME &&
            ((ipint->options & (1 << OPENLI_IPINT_OPTION_RADIUS_IDENT_USER))\
            == 0)) {
        return 0;
    }

    if (uid->method == USER_IDENT_RADIUS_CSID &&
            ((ipint->options & (1 << OPENLI_IPINT_OPTION_RADIUS_IDENT_CSID)) == 0)) {
        return 0;
    }

    return 1;
}

static int newly_active_session(collector_sync_t *sync,
        user_intercept_list_t *userint, internet_user_t *iuser,
        access_session_t *sess, user_identity_t *uid) {

    int mapret = 0;
    sync_sendq_t *sendq, *tmpq;
    ipintercept_t *ipint, *tmp;

    if (sess->sessipcount > 0) {
        mapret = add_ip_to_session_mapping(sync, sess, iuser);
        if (mapret < 0) {
            logger(LOG_INFO,
                "OpenLI: error while updating IP->session map in sync thread.");
            return -1;
        }
        sess->ips_mapped = 1;
    }

    if (!userint) {
        return 0;
    }

    /* Session has been confirmed for a target; time to start intercepting
     * packets involving the session IP.
     */
    HASH_ITER(hh_user, userint->intlist, ipint, tmp) {
        if (!identity_match_intercept(ipint, uid)) {
            continue;
        }
        HASH_ITER(hh, (sync_sendq_t *)(sync->glob->collector_queues),
                sendq, tmpq) {
            push_session_ips_to_collector_queue(sendq->q, ipint, sess);
        }
    }
    pthread_mutex_lock(sync->glob->stats_mutex);
    sync->glob->stats->ipsessions_added_diff ++;
    sync->glob->stats->ipsessions_added_total ++;
    pthread_mutex_unlock(sync->glob->stats_mutex);
    return 0;


}

static inline int is_default_radius_username(collector_sync_t *sync,
        user_identity_t *uid) {

    default_radius_user_t *found;

    if (uid->method != USER_IDENT_RADIUS_USERNAME) {
        return 0;
    }

    HASH_FIND(hh, sync->defaultradiususers, uid->idstr, uid->idlength,
            found);

    if (found) {
        return 1;
    }

    return 0;
}

static int update_user_sessions(collector_sync_t *sync, libtrace_packet_t *pkt,
        uint8_t accesstype) {

    access_plugin_t *p = NULL;
    user_identity_t *identities = NULL;
    internet_user_t *iuser;
    access_session_t *sess = NULL;
    access_action_t accessaction;
    session_state_t oldstate, newstate;
    user_intercept_list_t *userint;
    ipintercept_t *ipint, *tmp;
    int expcount = 0;
    void *parseddata = NULL;
    int i, ret, useridcnt = 0;

    oldstate = SESSION_STATE_NEW;
    newstate = SESSION_STATE_NEW;

    if (accesstype == ACCESS_RADIUS) {
        p = sync->radiusplugin;
    }

    if (!p) {
        logger(LOG_INFO, "OpenLI: tried to update user sessions using an unsupported access type: %u", accesstype);
        return -1;
    }

    parseddata = p->process_packet(p, pkt);

    if (parseddata == NULL) {
        logger(LOG_INFO, "OpenLI: unable to parse %s packet", p->name);
        pthread_mutex_lock(sync->glob->stats_mutex);
        sync->glob->stats->bad_ip_session_packets ++;
        pthread_mutex_unlock(sync->glob->stats_mutex);
        return -1;
    }

    ret = 0;
    identities = p->get_userid(p, parseddata, &useridcnt);
    if (identities == NULL) {
        /* Probably an orphaned response packet */
        goto endupdate;
    }

    for (i = 0; i < useridcnt; i++) {
        /* If id type is RADIUS username and idstr is in the list of
         * default usernames, then ignore it */

        if (is_default_radius_username(sync, &(identities[i]))) {
            continue;
        }

        iuser = lookup_userid(sync, &identities[i]);
        if (!iuser) {
            ret = -1;
            break;
        }
        sess = p->update_session_state(p, parseddata,
                identities[i].plugindata, &(iuser->sessions), &oldstate,
                &newstate, &accessaction);
        if (!sess) {
            /* Unable to assign packet to a session, just quietly ignore it */
            continue;
        }

        if (sync->userintercepts != NULL) {
            HASH_FIND(hh, sync->userintercepts, iuser->userid,
                    strlen(iuser->userid), userint);
        } else {
            userint = NULL;
        }

        if (oldstate != newstate) {
            if (newstate == SESSION_STATE_ACTIVE) {
                ret = newly_active_session(sync, userint, iuser, sess,
                        &(identities[i]));
                if (ret < 0) {
                    logger(LOG_INFO, "OpenLI: error while processing new active IP session in sync thread.");
                    break;
                }

            } else if (newstate == SESSION_STATE_OVER) {
                /* If this was an active intercept, tell our threads to
                 * stop intercepting traffic for this session */
                if (userint) {
                    HASH_ITER(hh_user, userint->intlist, ipint, tmp) {
                        if (identity_match_intercept(ipint, &(identities[i]))) {
                            push_session_update_to_threads(
                                    sync->glob->collector_queues,
                                    sess, ipint, OPENLI_PUSH_HALT_IPINTERCEPT);
                        }
                    }
                    pthread_mutex_lock(sync->glob->stats_mutex);
                    sync->glob->stats->ipsessions_ended_diff ++;
                    sync->glob->stats->ipsessions_ended_total ++;
                    pthread_mutex_unlock(sync->glob->stats_mutex);
                }

                if (remove_ip_to_session_mapping(sync, sess) < 0) {
                    logger(LOG_INFO, "OpenLI: error while removing IP->session mapping in sync thread.");
                }
            }
        }

        if (userint) {
            HASH_ITER(hh_user, userint->intlist, ipint, tmp) {
                if (!identity_match_intercept(ipint, &(identities[i]))) {
                    continue;
                }

                if (ipint->common.targetagency == NULL ||
                        strcmp(ipint->common.targetagency,"pcapdisk") == 0) {
                    uint32_t seqno;

                    seqno = p->get_packet_sequence(p, parseddata);
                    if (export_raw_sync_packet_content(p, sync, ipint,
                            parseddata, seqno, sess->cin) > 0) {
                        expcount ++;
                    }
                } else if (accessaction != ACCESS_ACTION_NONE) {
                    create_iri_from_packet_event(sync, sess, ipint, p,
                            parseddata);
                    expcount ++;
                }
            }
        }
        if (sess && oldstate != newstate && newstate == SESSION_STATE_OVER) {
            HASH_DELETE(hh, iuser->sessions, sess);
            free_single_session(sess);
        }
    }


endupdate:
    if (parseddata) {
        p->destroy_parsed_data(p, parseddata);
    }

    if (identities) {
        for (i = 0; i < useridcnt; i++) {
            if (identities[i].idstr) {
                free(identities[i].idstr);
            }
        }
        free(identities);
    }

    if (ret < 0) {
        return -1;
    }

    if (expcount == 0) {
        return 0;
    }

    return 1;
}

int add_x2x3_to_sync(collector_sync_t *sync, char *identifier, char *addr,
        char *port) {
    x_input_sync_t *found;
    char sockname[1024];
    int hwm = 1000, timeout=1000;

    if (!identifier) {
        return -1;
    }

    HASH_FIND(hh, sync->x2x3_queues, identifier, strlen(identifier), found);
    if (found) {
        /* we already have a PUSH ZMQ for this identifier */
        return 0;
    }

    snprintf(sockname, 1024, "inproc://openlix2x3_sync-%s", identifier);

    found = calloc(1, sizeof(x_input_sync_t));
    found->identifier = strdup(identifier);
    if (addr) {
        found->listenaddr = strdup(addr);
    }
    if (port) {
        found->listenport = strdup(port);
    }
    found->zmq_socket = zmq_socket(sync->glob->zmq_ctxt, ZMQ_PUSH);
    if (zmq_setsockopt(found->zmq_socket, ZMQ_SNDHWM, &hwm, sizeof(hwm)) < 0) {
        logger(LOG_INFO,
                "OpenLI: error while configuring control ZMQ for X2/X3 %s: %s",
                identifier, strerror(errno));
        goto x2x3setup_fail;
    }
    if (zmq_setsockopt(found->zmq_socket, ZMQ_SNDTIMEO, &timeout,
                sizeof(timeout)) < 0) {
        logger(LOG_INFO,
                "OpenLI: error while configuring control ZMQ for X2/X3 %s: %s",
                identifier, strerror(errno));
        goto x2x3setup_fail;
    }

    if (zmq_connect(found->zmq_socket, sockname) < 0) {
        logger(LOG_INFO,
                "OpenLI: error when connecting to control ZMQ for X2/X3 %s: %s",
                identifier, strerror(errno));
        goto x2x3setup_fail;
    }
    HASH_ADD_KEYPTR(hh, sync->x2x3_queues, found->identifier,
            strlen(found->identifier), found);
    return 1;

x2x3setup_fail:
    zmq_close(found->zmq_socket);
    free(found->identifier);
    free(found);
    return -1;
}

static int set_upcoming_timer(collector_sync_t *sync) {
    struct itimerspec its;
    sync->upcomingtimerfd = timerfd_create(CLOCK_MONOTONIC, 0);

    if (sync->upcomingtimerfd == -1) {
        return -1;
    }

    if (fcntl(sync->upcomingtimerfd, F_SETFL, fcntl(sync->upcomingtimerfd,
            F_GETFL, 0) | O_NONBLOCK) < 0) {
        return -1;
    }

    its.it_interval.tv_sec = 1;
    its.it_interval.tv_nsec = 0;
    its.it_value.tv_sec = 1;
    its.it_value.tv_nsec = 0;

    timerfd_settime(sync->upcomingtimerfd, 0, &its, NULL);
    return 0;
}

int sync_thread_main(collector_sync_t *sync) {
    zmq_pollitem_t items[3];
    openli_state_update_t recvd;
    int rc;

    items[0].socket = sync->zmq_colsock;
    items[0].events = ZMQ_POLLIN;

    items[1].socket = NULL;
    items[1].fd = sync->instruct_fd;
    items[1].events = sync->instruct_events;

    if (sync->upcomingtimerfd == -1) {
        set_upcoming_timer(sync);
    }

    if (sync->upcomingtimerfd != -1) {
        items[2].socket = NULL;
        items[2].fd = sync->upcomingtimerfd;
        items[2].events = ZMQ_POLLIN;
    }

    if (zmq_poll(items, 3, 50) < 0) {
        return -1;
    }

    if (items[1].revents & ZMQ_POLLERR) {
        sync_disconnect_provisioner(sync, 0);
        return 0;
    }

    if (items[2].revents & ZMQ_POLLIN) {
        struct timeval tv;
        char readbuf[16];
        ipintercept_t *ipint_v;

        if (read(sync->upcomingtimerfd, readbuf, 16) > 0) {
            gettimeofday(&tv, NULL);

            if ((tv.tv_sec % 10) == 0) {
                x_input_sync_t *xpush, *xtmp;
                x_input_t *xrun;
                uint8_t x_running = 0;
                colsync_udp_sink_t *sink, *sinktmp;

                HASH_ITER(hh, sync->x2x3_queues, xpush, xtmp) {

                    if (xpush->listenaddr == NULL ||
                            xpush->listenport == NULL) {
                        continue;
                    }
                    pthread_rwlock_rdlock(sync->xinput_mutex);
                    HASH_FIND(hh, *(sync->glob_xinputs), xpush->identifier,
                            strlen(xpush->identifier), xrun);
                    if (xrun) {
                        x_running = __atomic_load_n(&(xrun->is_listening),
                                __ATOMIC_ACQUIRE);
                    }
                    pthread_rwlock_unlock(sync->xinput_mutex);

                    if (push_x2x3_listener_details_onto_net_buffer(
                            sync->outgoing,
                            xpush->listenaddr, xpush->listenport,
                            (uint64_t)tv.tv_sec, x_running) < 0) {
                        logger(LOG_INFO,"OpenLI: collector is unable to queue X2/X3 listener update message (%s) for provisioner.", xpush->identifier);
                    }
                }
                pthread_mutex_lock(&(sync->glob->mutex));
                HASH_ITER(hh, sync->glob->udpsinks, sink, sinktmp) {
                    if (sink->listenaddr == NULL || sink->identifier == NULL ||
                            sink->listenport == NULL) {
                        continue;
                    }
                    if (push_udp_sink_onto_net_buffer(sync->outgoing,
                            sink->listenaddr, sink->listenport,
                            sink->identifier, (uint64_t)tv.tv_sec,
                            OPENLI_PROTO_ADD_COLLECTOR_UDPSINK) < 0) {
                        logger(LOG_INFO,"OpenLI: collector is unable to queue UDP sink update message (%s) for provisioner.", sink->key);
                    }
                }
                pthread_mutex_unlock(&(sync->glob->mutex));
                sync->instruct_events = ZMQ_POLLIN | ZMQ_POLLOUT | ZMQ_POLLERR;
            }
            do {
                ipint_v = (ipintercept_t *)check_intercept_time_event(
                        &(sync->upcoming_intercept_events), tv.tv_sec);
                if (ipint_v) {
                    generate_startend_ipiris(sync, ipint_v, tv.tv_sec);
                }
            } while (ipint_v);

        }
    }

    if (items[1].revents & ZMQ_POLLOUT) {
        if (send_to_provisioner(sync) <= 0) {
            sync_disconnect_provisioner(sync, 0);
            return 0;
        }
    }

    /* Don't process any incoming messages from the provisioner until
     * all of our processing threads have started up. This helps avoid
     * concurrency issues where we end up doing duplicate announcements
     * of "active" intercepts because we announce them both as soon as
     * we get the message from the provisioner and then again when the
     * HELLO message comes in from the processing threads.
     *
     * NOTE: we should consider just removing HELLO messages entirely,
     * as they communicate no useful information and we should be able
     * to push messages onto the queue for a processing thread, even if
     * the thread itself is still in the process of starting up.
     */
    if ((items[1].revents & ZMQ_POLLIN) &&
            sync->hellosreceived >= sync->glob->total_col_threads) {
        if ((rc = recv_from_provisioner(sync)) <= 0) {
            sync_disconnect_provisioner(sync, 0);
            return 0;
        }
    }

    if (items[0].revents & ZMQ_POLLIN) {
        do {
            rc = zmq_recv(sync->zmq_colsock, &recvd, sizeof(recvd),
                    ZMQ_DONTWAIT);
            if (rc < 0) {
                if (errno == EAGAIN) {
                    return 0;
                }
                logger(LOG_INFO, "openli-collector: IP sync thread had an error receiving message from collector threads: %s", strerror(errno));
                return -1;
            }

            /* If a hello from a thread, push all active intercepts back */
            if (recvd.type == OPENLI_UPDATE_HELLO) {
                push_all_active_intercepts(sync, recvd.data.replyq);
                push_all_coreservers(sync->coreservers, recvd.data.replyq);
                sync->hellosreceived ++;

                if (sync->hellosreceived == sync->glob->total_col_threads) {
                    logger(LOG_INFO, "openli-collector: all processing threads have reported for duty");
                }
            }


            /* If an update from a thread, update appropriate internal state */

            /* If this resolves an unknown mapping or changes an existing one,
             * push II update messages to processing threads */

            /* If this relates to an active intercept, create IRI and export */
            if (recvd.type == OPENLI_UPDATE_RADIUS ||
                    recvd.type == OPENLI_UPDATE_GTP) {
                int ret;
                int accesstype;

                if (recvd.type == OPENLI_UPDATE_RADIUS) {
                    accesstype = ACCESS_RADIUS;
                } else if (recvd.type == OPENLI_UPDATE_GTP) {
                    accesstype = ACCESS_GTP;
                }

                if ((ret = update_user_sessions(sync, RECVD_PKT,
                            accesstype)) < 0) {
                    /* If a user has screwed up their RADIUS config and we
                     * see non-RADIUS packets here, we probably want to limit the
                     * number of times we complain about this... FIXME */
                    logger(LOG_INFO,
                            "OpenLI: sync thread received an invalid packet");
                }

                if (sync->zmq_packet_return) {
                    ret = zmq_send(sync->zmq_packet_return, &RECVD_PKT,
                            sizeof(RECVD_PKT), ZMQ_DONTWAIT);
                    if (ret < 0) {
                        trace_destroy_packet(RECVD_PKT);
                    }
                } else {
                    trace_destroy_packet(RECVD_PKT);
                }
            }

        } while (rc > 0);
    }

    return 0;
}

void sync_publish_rmq_config(collector_sync_t *sync) {
    openli_export_recv_t *expmsg;
    size_t i;

    pthread_rwlock_rdlock(sync->info_mutex);

    for (i = 0; i < sync->forwardcount; i++) {
        expmsg = calloc(1, sizeof(openli_export_recv_t));
        expmsg->type = OPENLI_EXPORT_RMQ_CONFIG;
        copy_openli_rmq_config(sync->rmqconfig, &(expmsg->data.rmqconf));
        publish_openli_msg(sync->zmq_fwdctrlsocks[i], expmsg);
    }

    pthread_rwlock_unlock(sync->info_mutex);
}

// vim: set sw=4 tabstop=4 softtabstop=4 expandtab :
