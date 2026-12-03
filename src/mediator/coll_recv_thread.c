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

#include <unistd.h>
#include <assert.h>

#include "netcomms.h"
#include "util.h"
#include "logger.h"
#include "coll_recv_thread.h"
#include "lea_send_thread.h"
#include "mediator_rmq.h"
#include "openli_epoll.h"
#include "etsili_core.h"
#include "mediator.h"

/** This file implements a "collector receive" thread for the OpenLI mediator.
 *  Each OpenLI collector that reports to a mediator will be handled using
 *  a separate instance of one of these threads.
 *
 *  The core functionality of a collector receive thread is to:
 *    - receive LI records from the collector via either a RMQ queue hosted
 *      on the collector OR a TCP socket
 *    - insert each received record into the appropriate internal RMQ queue,
 *      named after the LIID that the record was intercepted for and the
 *      record type (e.g. IRI or CC).
 *
 */

/** Maximum amount of data (in bytes) to receive from a collector before
 *  returning to the main epoll loop
 */
#define MAX_COLL_RECV (10 * 1024 * 1024)

/** Period of inactivity before we decide to remove our internal state for
 *  an LIID queue declared on the local RabbitMQ instance -- if we see the
 *  LIID again after removal, we'll just re-declare the queue.
 *
 *  Note: the queue will NOT be deleted from RabbitMQ until the "x-expires"
 *  threshold for inactivity is reached. This is set when the queue is
 *  declared -- 30 mins is the original default I've set.
 */
#define LIID_QUEUE_EXPIRY_THRESH (10 * 60)

/** The frequency (in seconds) that we should check if the LIID -> agency
 *  mapping has changed.
 *
 *  Ideally, this would never change but misconfigurations are always
 *  possible so we need to handle that case.
 */
#define AGENCY_MAPPING_CHECK_FREQ (5)

#define COLL_OUTSTANDING_PUB_CONFIRMS(col) \
    ((col)->total_cc_unacked > 0 || (col)->total_iri_unacked > 0 || \
     (col)->total_raw_unacked > 0)

/** Initialises the shared configuration for the collectors managed by a
 *  mediator.
 *
 *  @param config       The global config for the collectors that is to be
 *                      initialised.
 *  @param usetls       The value of the global flag that indicates whether
 *                      new collector connections must use TLS.
 *  @param sslconf      A pointer to the SSL configuration for this mediator.
 *  @param rmqconf      A pointer to the RabbitMQ configuration for this
 *                      mediator.
 *  @param mediatorid   The ID number of the mediator
 *  @param operatorid   The ID string for the operator who is running this
 *                      mediator
 */
void init_med_collector_config(mediator_collector_config_t *config,
        uint8_t usetls, openli_ssl_config_t *sslconf,
        openli_RMQ_config_t *rmqconf, uint32_t mediatorid,
        char *operatorid, uint32_t record_count_frequency) {

    config->usingtls = usetls;
    config->sslconf = sslconf;
    config->rmqconf = rmqconf;
    config->parent_mediatorid = mediatorid;
    if (operatorid) {
        config->operatorid = strdup(operatorid);
    } else {
        config->operatorid = NULL;
    }
    config->record_count_frequency = record_count_frequency;

    pthread_mutex_init(&(config->mutex), NULL);
}

/** Updates the shared configuration for the collectors managed by a
 *  mediator.
 *
 *  @param config       The global config for the collectors that is to be
 *                      updated.
 *  @param usetls       The value of the global flag that indicates whether
 *                      new collector connections must use TLS.
 *  @param mediatorid   The ID number of the mediator
 *  @param operatorid   The ID string for the operator who is running this
 *                      mediator
 */
void update_med_collector_config(mediator_collector_config_t *config,
        uint8_t usetls, uint32_t mediatorid, char *operatorid,
        uint32_t record_count_frequency) {

    pthread_mutex_lock(&(config->mutex));

    config->usingtls = usetls;
    config->parent_mediatorid = mediatorid;
    if (config->operatorid) {
        free(config->operatorid);
    }
    if (operatorid) {
        config->operatorid = strdup(operatorid);
    }
    config->record_count_frequency = record_count_frequency;

    pthread_mutex_unlock(&(config->mutex));
}

/** Frees any resources allocated to the shared collector configuration.
 *
 *
 *  @param config       The global config to be destroyed
 */
void destroy_med_collector_config(mediator_collector_config_t *config) {
    if (config->operatorid) {
        free(config->operatorid);
    }
    pthread_mutex_destroy(&(config->mutex));
}

/** Grabs the mutex for the shared collector configuration to prevent
 *  any other threads from modifying it while we're reading it.
 *
 *  @param config       The global config to be locked
 */
void lock_med_collector_config(mediator_collector_config_t *config) {
    pthread_mutex_lock(&(config->mutex));
}

/** Releases the mutex for the shared collector configuration.
 *
 *  @param config       The global config to be unlocked
 */
void unlock_med_collector_config(mediator_collector_config_t *config) {
    pthread_mutex_unlock(&(config->mutex));
}

static inline int has_outstanding_pub_confirms(coll_recv_t *col) {
    col_known_liid_t *known, *tmp;

    HASH_ITER(hh, col->known_liids, known, tmp) {
        if (known->cc_queue.count > 0 || known->iri_queue.count > 0 ||
                known->raw_queue.count > 0) {
            return 1;
        }
    }
    return 0;
}

static void init_liid_saved_queue(col_saved_queue_t *q) {
    q->capacity = COL_SAVED_QUEUE_CAPACITY;
    q->slots = calloc(q->capacity, sizeof(saved_received_data_t));
    q->head = 0;
    q->tail = 0;
    q->count = 0;
}

static void destroy_liid_saved_queue(col_saved_queue_t *q) {
    uint32_t i;

    if (q->slots) {
        for (i = 0; i < q->capacity; i++) {
            if (q->slots[i].msgbody) {
                free(q->slots[i].msgbody);
            }
        }
        free(q->slots);
        q->slots = NULL;
    }
}

static int expand_liid_saved_queue(col_saved_queue_t *q, unsigned char *liid) {
    uint32_t newcap = q->capacity * 2;
    saved_received_data_t *new_slots;

    if (newcap >= COL_MAX_SAVED_QUEUE_CAPACITY) {
        logger(LOG_INFO, "OpenLI mediator: coll_recv_thread buffering has reached maximum capacity for LIID %s, now dropping intercept records", liid);
        return -1;
    }

    new_slots = calloc(newcap, sizeof(saved_received_data_t));
    if (new_slots == NULL) {
        logger(LOG_INFO, "OpenLI mediator: OOM in expand_liid_saved_queue");
        return -1;
    }

    if (q->head < q->tail) {
        memcpy(new_slots, q->slots + q->head,
                q->count * sizeof(saved_received_data_t));
    } else if (q->count > 0) {
        uint32_t first = q->capacity - q->head;
        memcpy(new_slots, q->slots + q->head,
                first * sizeof(saved_received_data_t));
        memcpy(new_slots + first, q->slots,
                q->tail * sizeof(saved_received_data_t));
    }

    free(q->slots);
    q->slots = new_slots;
    q->head = 0;
    q->tail = q->count;
    q->capacity = newcap;

    logger(LOG_INFO, "OpenLI mediator: coll_recv_thread has expanded buffer for LIID %s to %u slots", liid, newcap);
    return 0;
}

static inline int enqueue_liid_saved_queue(col_saved_queue_t *q,
        unsigned char *liid,
        uint8_t *msgbody, uint16_t msglen, openli_proto_msgtype_t msgtype) {

    saved_received_data_t *slot;
    if (q->count >= q->capacity) {
        if (expand_liid_saved_queue(q, liid) < 0) {
            return -1;
        }
    }

    slot = &(q->slots[q->tail]);
    if (slot->alloc_len < msglen) {
        uint32_t to_alloc = (msglen < 2048) ? 2048 : msglen;
        uint8_t *newbody;

        newbody = realloc(slot->msgbody, to_alloc);
        if (newbody == NULL) {
            return -1;
        }
        slot->msgbody = newbody;
        slot->alloc_len = to_alloc;
    }
    memcpy(slot->msgbody, msgbody, msglen);
    slot->msglen = msglen;
    slot->delivtag = 0;
    slot->msgtype = msgtype;

    q->tail = (q->tail + 1) % q->capacity;
    q->count ++;
    return 0;
}

static inline uint32_t pop_batch_from_saved_queue(col_saved_queue_t *q,
        openli_cc_batch_record_t *records, uint32_t maxrecs) {
    uint32_t batchcnt = 0;
    uint32_t idx = q->head;

    while (batchcnt < maxrecs && batchcnt < q->count) {
        records[batchcnt].body = q->slots[idx].msgbody;
        records[batchcnt].len = q->slots[idx].msglen;
        idx = (idx + 1) % q->capacity;
        batchcnt ++;
    }

    return batchcnt;
}

static inline void shrink_liid_saved_queue(col_saved_queue_t *q) {
    uint32_t i;

    if (q->count == 0 && q->capacity > COL_SAVED_QUEUE_CAPACITY) {
        for (i = COL_SAVED_QUEUE_CAPACITY; i < q->capacity; i++) {
            if (q->slots[i].msgbody) {
                free(q->slots[i].msgbody);
                q->slots[i].msgbody = NULL;
                q->slots[i].alloc_len = 0;
            }
        }
        saved_received_data_t *shrunk = realloc(q->slots,
                COL_SAVED_QUEUE_CAPACITY * sizeof(saved_received_data_t));
        if (shrunk) {
            q->slots = shrunk;
            q->capacity = COL_SAVED_QUEUE_CAPACITY;
            q->head = 0;
            q->tail = 0;
        }
    }
}

static inline void advance_saved_queue_head(col_saved_queue_t *q,
        uint32_t advance) {

    if (advance > q->count) {
        advance = q->count;
    }
    q->head = (q->head + advance) % q->capacity;
    q->count -= advance;
    shrink_liid_saved_queue(q);
}

static col_known_liid_t *create_new_known_liid(coll_recv_t *col,
        unsigned char *liidstr) {

    col_known_liid_t *found;
    char qname[1024];
    /* This is an LIID that we haven't seen before (or recently), so
     * make sure we have a set of internal mediator RMQ queues for it.
     */
    found = (col_known_liid_t *)calloc(1, sizeof(col_known_liid_t));
    found->liid = strdup((const char *)liidstr);
    found->liidlen = strlen(found->liid);
    found->lastseen = 0;
    found->declared_raw_rmq = 0;
    found->declared_int_rmq = 0;
    found->provisioner_withdrawn = 0;

    snprintf(qname, 1024, "%s-iri", found->liid);
    found->queuenames[0] = strdup(qname);
    snprintf(qname, 1024, "%s-cc", found->liid);
    found->queuenames[1] = strdup(qname);
    snprintf(qname, 1024, "%s-rawip", found->liid);
    found->queuenames[2] = strdup(qname);

    init_liid_saved_queue(&(found->cc_queue));
    init_liid_saved_queue(&(found->iri_queue));
    init_liid_saved_queue(&(found->raw_queue));

    HASH_ADD_KEYPTR(hh, col->known_liids, found->liid, found->liidlen,
            found);
    logger(LOG_INFO,
            "OpenLI Mediator: LIID %s has been seen coming from collector %s",
            found->liid, col->ipaddr);

    return found;
}

/** Removes any local state for LIIDs which our collector has not sent
 *  any data for recently.
 *
 *  @param col      The state object for this collector receive thread
 */
static void remove_expired_liid_queues(coll_recv_t *col) {
    col_known_liid_t *known, *tmp;
    struct timeval tv;

    gettimeofday(&tv, NULL);

    HASH_ITER(hh, col->known_liids, known, tmp) {
        if (tv.tv_sec - known->lastseen < LIID_QUEUE_EXPIRY_THRESH) {
            /* Not expired yet, so redeclare the queue to keep rabbitmq
             * from deleting it accidentally */
            if (declare_mediator_liid_RMQ_queue(col->amqp_producer_state,
                    known->liid, &(col->rmq_blocked)) > 0) {
                known->declared_int_rmq = 1;
            }
            continue;
        }

        if (known->liid) {
            free(known->liid);
        }
        if (known->queuenames[0]) {
            free((void *)known->queuenames[0]);
        }
        if (known->queuenames[1]) {
            free((void *)known->queuenames[1]);
        }
        if (known->queuenames[2]) {
            free((void *)known->queuenames[2]);
        }
        destroy_liid_saved_queue(&(known->cc_queue));
        destroy_liid_saved_queue(&(known->iri_queue));
        destroy_liid_saved_queue(&(known->raw_queue));
        if (col->cached_known == known) {
            col->cached_known = NULL;
            col->cached_liidlen = 0;
        }
        HASH_DELETE(hh, col->known_liids, known);
        free(known);
    }
}

static void destroy_rmq_colev(coll_recv_t *col) {

    if (col->incoming_rmq) {
        destroy_net_buffer(col->incoming_rmq, col->amqp_state);
    }
    if (col->amqp_state) {
        amqp_destroy_connection(col->amqp_state);
    }
    remove_openli_fdevent(col->rmq_colev);
    col->rmq_colev = NULL;
    col->amqp_state = NULL;
    col->incoming_rmq = NULL;
}

static col_known_liid_t *collrecv_save_message(coll_recv_t *col,
        unsigned char *liid,
        uint16_t liidlen, uint8_t *msgbody, uint16_t msglen,
        openli_proto_msgtype_t msgtype) {

    col_known_liid_t *known = NULL;

    if (col->cached_known && col->cached_liidlen == liidlen &&
            memcmp(col->cached_liid, liid, liidlen) == 0) {
        known = col->cached_known;
    } else {

        HASH_FIND(hh, col->known_liids, liid, liidlen, known);
        if (!known) {
            known = create_new_known_liid(col, liid);
        }
        if (known && liidlen < sizeof(col->cached_liid)) {
            col->cached_known = known;
            col->cached_liidlen = liidlen;
            memcpy(col->cached_liid, liid, liidlen);
        } else {
            col->cached_known = NULL;
            col->cached_liidlen = 0;
        }
    }

    if (!known) {
        return NULL;
    }

    if (msgtype == OPENLI_PROTO_ETSI_IRI) {
        if (enqueue_liid_saved_queue(&(known->iri_queue), liid,
                    msgbody, msglen, msgtype) < 0) {
            known->iris_dropped ++;
            return NULL;
        }
        known->iris_received ++;
    } else if (msgtype == OPENLI_PROTO_ETSI_CC) {
        if (enqueue_liid_saved_queue(&(known->cc_queue), liid,
                    msgbody, msglen, msgtype) < 0) {
            known->ccs_dropped ++;
            return NULL;
        }
        known->ccs_received ++;
    } else {
        if (enqueue_liid_saved_queue(&(known->raw_queue), liid,
                    msgbody, msglen, msgtype) < 0) {
            known->raw_dropped ++;
            return NULL;
        }
        known->raw_received ++;
    }

    return known;
}

/** Perform the necessary setup to establish a TLS connection with the
 *  OpenLI collector that we are responsible for.
 *
 *  @param col      The state object for this collector receive thread
 *
 *  @return -1 if an error occurs, OPENLI_EPOLL_COLLECTOR_HANDSHAKE if the
 *          connection is established but TLS handshake is incomplete,
 *          OPENLI_EPOLL_COLLECTOR if the connection is established and the
 *          TLS handshake has completed.
 */
static int start_collector_ssl(coll_recv_t *col) {

    int r;

    lock_med_collector_config(col->parentconfig);
    r = listen_ssl_socket(col->parentconfig->sslconf, &col->ssl, col->col_fd);
    unlock_med_collector_config(col->parentconfig);

    if (r == OPENLI_SSL_CONNECT_FAILED) {
        unsigned long e;
        const char *reason = NULL;

        close(col->col_fd);
        col->col_fd = -1;
        SSL_free(col->ssl);
        col->ssl = NULL;

        if (r != col->lastsslerror) {
            logger(LOG_INFO,
                    "OpenLI Mediator: SSL handshake failed for collector %s",
                    col->ipaddr);
        }
        col->tcp_status = OPENLI_DEST_STATE_ERR_TLS;
        e = ERR_get_error();
        reason = ERR_reason_error_string(e);
        snprintf(col->tcp_lasterror, sizeof(col->tcp_lasterror),
                "%s", reason ? reason : "unknown SSL error");
        col->lastsslerror = r;
        return -1;
    }

    col->using_tls = 1;
    if (r == OPENLI_SSL_CONNECT_WAITING) {
        return OPENLI_EPOLL_COLLECTOR_HANDSHAKE;
    }
    col->lastsslerror = 0;
    return OPENLI_EPOLL_COLLECTOR;
}

/** Connects to the RMQ queue for this mediator on the collector and
 *  (if successful) creates an epoll read event for the underlying TCP
 *  socket for the RMQ connection.
 *
 *  @param col          The state object for this collector receive thread
 *  @param epoll_fd     The epoll file descriptor to add the read event to
 *
 *  @return NULL if the RMQ connection cannot established or added to the
 *          epoll event list, otherwise returns a pointer to the mediator
 *          epoll event structure that was successfully created by this
 *          function.
 */
static openli_epoll_ev_t *prepare_collector_receive_rmq(coll_recv_t *col,
        int epoll_fd) {

    openli_epoll_ev_t *rmqev = NULL;
    int rmq_sock = -1;

    /* method defined in mediator_rmq.c -- establishes the RMQ connection */
    amqp_connection_state_t amqp_state = join_collector_RMQ(col);
    mediator_flag_status_change();

    if (!amqp_state) {
        if (!col->disabled_log) {
            logger(LOG_INFO, "OpenLI Mediator: error while connecting to RMQ for collector %s", col->ipaddr);
        }
        col->disabled_log = 1;
        return NULL;
    }

    /* Get the file descriptor from the RMQ connection so we can listen to
     * it via epoll.
     */
    rmq_sock = amqp_get_sockfd(amqp_state);
    if (rmq_sock < 0) {
        if (!col->disabled_log) {
            logger(LOG_INFO, "OpenLI Mediator: bad socket returned by RMQ for collector %s", col->ipaddr);
        }
        col->disabled_log = 1;
        col->rmq_status = OPENLI_RMQ_STATE_ERR_SOCKET;
        snprintf(col->rmq_lasterror, sizeof(col->rmq_lasterror),
                "amqp_get_sockfd() failed");
        return NULL;
    }

    col->amqp_state = amqp_state;
    /* Create a net buffer for receiving data from the RMQ socket */
    col->incoming_rmq = create_net_buffer(NETBUF_RECV, 0, NULL);

    /* Create an epoll event and add it to our epoll FD set */
    rmqev = create_openli_fdevent(epoll_fd, col, OPENLI_EPOLL_COL_RMQ, rmq_sock,
            EPOLLIN | EPOLLRDHUP);
    if (rmqev == NULL) {
        if (!col->disabled_log) {
            logger(LOG_INFO,
                    "OpenLI Mediator: unable to add RMQ fd for collector %s to epoll: %s",
                    col->ipaddr, strerror(errno));
        }
        col->disabled_log = 1;
        close(rmq_sock);
        return NULL;
    }
    col->disabled_log = 0;
    logger(LOG_INFO,
            "OpenLI Mediator: %d joined RMQ on collector %s successfully",
            col->col_fd, col->ipaddr);
    return rmqev;
}

/** Creates an epoll read event for an existing TCP socket that is
 *  connected to the OpenLI collector forwarding thread.
 *
 *  @param col          The state object for this collector receive thread
 *  @param epoll_fd     The epoll file descriptor to add the read event to
 *
 *  @return NULL if the socket cannot be added to the
 *          epoll event list, otherwise returns a pointer to the mediator
 *          epoll event structure that was successfully created by this
 *          function.
 */
static openli_epoll_ev_t *prepare_collector_receive_fd(coll_recv_t *col,
        int epoll_fd) {

    openli_epoll_ev_t *colev = NULL;
    int fdtype;

    /* If we are supposed to be using TLS, establish a TLS session */
    if (col->parentconfig->usingtls) {
        fdtype = start_collector_ssl(col);
    } else {
        /* Otherwise, we can use the existing socket as is */
        fdtype = OPENLI_EPOLL_COLLECTOR;
        col->using_tls = 0;
    }

    if (fdtype < 0) {
        return NULL;
    }

    /* Create an epoll event and add it to our epoll FD set */
    colev = create_openli_fdevent(epoll_fd, col, fdtype, col->col_fd,
            EPOLLIN | EPOLLRDHUP);
    if (colev == NULL && col->disabled_log == 0) {
        logger(LOG_INFO,
                "OpenLI Mediator: unable to add collector fd to epoll: %s",
                strerror(errno));
        col->disabled_log = 1;
        close(col->col_fd);
        col->col_fd = -1;
        return NULL;
    }

    /* Create a net buffer for receiving data from the TCP socket */
    if (col->incoming) {
        destroy_net_buffer(col->incoming, NULL);
    }
    col->incoming = create_net_buffer(NETBUF_RECV, col->col_fd,
            col->ssl);

    if (col->disabled_log == 0) {
        logger(LOG_INFO,
                "OpenLI Mediator: accepted connection from collector %s.",
                col->ipaddr);
    }
    return colev;
}

/** Completes a partially-established TLS handshake on the TCP socket that
 *  connects this thread to the collector.
 *
 *  @param col          The state object for this collector receive thread
 *  @param mev          The mediator epoll event for the TCP socket
 *
 *  @return -1 if an error occurs, 0 if the handshake remains incomplete, 1
 *          if the handshake is now complete
 */
static int continue_collector_handshake(coll_recv_t *col, openli_epoll_ev_t *mev) {

    int ret = SSL_accept(col->ssl);

    if (ret <= 0) {
        ret = SSL_get_error(col->ssl, ret);
        if (ret == SSL_ERROR_WANT_READ || ret == SSL_ERROR_WANT_WRITE) {
            /* Not fatal -- can keep trying */
            return 0;
        } else {
            logger(LOG_INFO, "OpenLI Mediator: Pending SSL handshake for collector %s failed", col->ipaddr);
            return -1;
        }
    }
    logger(LOG_INFO, "OpenLI Mediator: Pending SSL handshake for collector %s completed", col->ipaddr);
    col->lastsslerror = 0;
    mev->fdtype = OPENLI_EPOLL_COLLECTOR;

    return 1;
}

static void increment_col_drop_counter(coll_recv_t *col) {

    col->dropped_recs ++;
    if (col->dropped_recs == 10 || col->dropped_recs % 1000 == 0) {
        logger(LOG_INFO,
                "OpenLI mediator: dropped %lu records from collector %s so far",
                col->dropped_recs, col->ipaddr);
    }
}

static int process_fwd_hello(coll_recv_t *col, uint8_t *msgbody,
        uint16_t msglen) {

    struct fwd_hello_body *hellomsg;

    if (msglen < sizeof(int) + sizeof(uint8_t) ||
            msglen > sizeof(struct fwd_hello_body)) {
        if (!col->disabled_log) {
            logger(LOG_INFO, "OpenLI mediator: unexpected size for forwarder hello message from collector %s: %u",
                    col->ipaddr, msglen);
        }
        return -1;
    }

    hellomsg = (struct fwd_hello_body *)msgbody;
    col->forwarder_id = ntohl(hellomsg->threadid);

    if (msglen == sizeof(struct fwd_hello_body)) {
        uuid_copy(col->uuid, hellomsg->uuid);
        uuid_unparse(col->uuid, col->uuidstr);
    } else {
        uuid_clear(col->uuid);
        col->uuidstr[0] = '\0';
    }
    if (col->forwarder_id == 0) {
        logger(LOG_INFO, "OpenLI mediator: collector %s transport changed: now using %s",
                col->ipaddr,
                hellomsg->using_rmq ? "RabbitMQ" : "TCP");
    }
    col->forwarder_using_rmq = hellomsg->using_rmq;

    col->tcp_status = OPENLI_DEST_STATE_CONNECTED;
    col->tcp_lasterror[0] = '\0';
    mediator_flag_status_change();
    return 1;
}

static int _process_received_data(coll_recv_t *col, uint8_t *msgbody,
        uint16_t msglen, openli_proto_msgtype_t msgtype,
        col_known_liid_t *found) {

    struct timeval tv;
    int r = 0;

    /* The queue that this record must be published to is derived from
     * the LIID for the record and the record type
     */
    if (col->disabled_log) {
        col->disabled_log = 0;
    }

    if (!found) {
        return 0;
    }

    if (found->provisioner_withdrawn) {
        /* The intercept has been halted and this is a leftover record that
         * we hadn't processed in time -- I guess we just have to discard it
         * as the LEA threads are not going to consume it anyway
         *
         */
        return 0;
    }

    if (found->declared_int_rmq == 0) {
        /* declare amqp queue for this LIID */
        r = declare_mediator_liid_RMQ_queue(col->amqp_producer_state,
                    found->liid, &(col->rmq_blocked));
        if (r < 0) {
            logger(LOG_INFO, "OpenLI Mediator: failed to create internal RMQ queues for LIID %s in collector thread %s", found->liid, col->ipaddr);
            return 0;
        }
        if (r > 0) {
            found->declared_int_rmq = 1;
        }
    }

    gettimeofday(&tv, NULL);
    found->lastseen = tv.tv_sec;

    /* Hand off to publishing methods defined in mediator_rmq.c */
    /* CC is published in batches at the end of this receive pass.
     * collrecv_save_message() has already retained this record.
     */
    if (msgtype == OPENLI_PROTO_ETSI_CC) {
        if (found->declared_int_rmq) {
            r = 1;
        } else {
            increment_col_drop_counter(col);
            r = 0;
        }
    }

    if (msgtype == OPENLI_PROTO_ETSI_IRI) {
        if (found->declared_int_rmq) {
            uint32_t slot_idx;
            r = publish_iri_on_mediator_liid_RMQ_queue(
                    col->amqp_producer_state, msgbody, msglen,
                    found->liid, found->queuenames[0], &(col->rmq_blocked));
            if (r < 0) {
                logger(LOG_INFO, "OpenLI Mediator: collector thread for %s has disconnected from local RMQ instance after failing to publish an IRI", col->ipaddr);
                disconnect_mediator_producer_RMQ(col);
                r = 0;
            } else {
                if (r > 0) {
                    found->iris_published ++;
                }
                if (found->iri_queue.tail == 0) {
                    slot_idx = found->iri_queue.capacity - 1;
                } else {
                    slot_idx = found->iri_queue.tail - 1;
                }

                col->total_iri_unacked ++;
                col->iris_published ++;
                found->iri_queue.slots[slot_idx].delivtag = col->iris_published;
            }

        } else {
            increment_col_drop_counter(col);
            r = 0;
        }
    }

    if (msgtype == OPENLI_PROTO_RAWIP_SYNC ||
            msgtype == OPENLI_PROTO_RAWIP_CC ||
            msgtype == OPENLI_PROTO_RAWIP_IRI) {

        /* declare a queue for raw IP */
        if (!found->declared_raw_rmq) {
            r = declare_mediator_rawip_RMQ_queue(col->amqp_producer_state,
                    found->liid, &(col->rmq_blocked));
            if (r < 0) {
                return 0;
            } else if (r > 0) {
                found->declared_raw_rmq = 1;
            }
        }
        /* RAWIP is published in batches at the end of this receive pass.
         * collrecv_save_message() has already retained this record.
         */
        if (found->declared_raw_rmq) {
            r = 1;
        } else {
            increment_col_drop_counter(col);
            r = 0;
        }
    }

    return r;

}

static int publish_pending_cc_batches(coll_recv_t *col) {
    openli_cc_batch_record_t records[OPENLI_CC_BATCH_MAX_RECORDS];
    col_known_liid_t *known, *tmp;

    HASH_ITER(hh, col->known_liids, known, tmp) {
        col_saved_queue_t *q = &(known->cc_queue);
        uint32_t checked = 0;
        uint32_t idx = 0, tag_idx;

        if (q->count == 0 || !known->declared_int_rmq) {
            continue;
        }
        idx = q->head;
        while (checked < q->count) {
            size_t bodylen = 8;
            uint16_t count = 0;
            uint32_t start_index = 0;
            int r;

            while (checked < q->count && count < OPENLI_CC_BATCH_MAX_RECORDS) {
                saved_received_data_t *slot = &(q->slots[idx]);
                if (slot->delivtag != 0 || slot->msgbody == NULL) {
                    idx = (idx + 1) % q->capacity;
                    checked ++;
                    continue;
                }

                if (bodylen > OPENLI_CC_BATCH_MAX_BYTES - 2U - slot->msglen) {
                    break;
                }

                if (count == 0) {
                    start_index = idx;
                }

                records[count].body = slot->msgbody;
                records[count].len = slot->msglen;
                bodylen += 2U + slot->msglen;
                idx = (idx + 1) % q->capacity;
                count ++;
                checked ++;
            }

            if (count == 0) {
                break;
            }

            r = publish_cc_batch_on_mediator_liid_RMQ_queue(
                    col->amqp_producer_state, records, count, known->liid,
                    known->queuenames[1], &(col->rmq_blocked));
            if (r <= 0) {
                return r;
            } else {
                known->ccs_published += count;
            }
            col->ccs_published ++;
            tag_idx = start_index;
            for (size_t i = 0; i < count; i++) {
                q->slots[tag_idx].delivtag = col->ccs_published;
                tag_idx = (tag_idx + 1) % q->capacity;
            }
            col->total_cc_unacked += count;
        }
    }

    return 1;

}

static int publish_pending_raw_batches(coll_recv_t *col) {
    openli_rawip_batch_record_t records[OPENLI_RAWIP_BATCH_MAX_RECORDS];
    col_known_liid_t *known, *tmp;

    HASH_ITER(hh, col->known_liids, known, tmp) {
        col_saved_queue_t *q = &(known->raw_queue);
        uint32_t checked = 0;
        uint32_t idx = 0, tag_idx;

        if (q->count == 0 || !known->declared_raw_rmq) {
            continue;
        }
        idx = q->head;
        while (checked < q->count) {
            size_t bodylen = 8;
            uint16_t count = 0;
            uint32_t start_index = 0;
            int r;

            while (checked < q->count &&
                    count < OPENLI_RAWIP_BATCH_MAX_RECORDS) {
                saved_received_data_t *slot = &(q->slots[idx]);
                if (slot->delivtag != 0 || slot->msgbody == NULL) {
                    idx = (idx + 1) % q->capacity;
                    checked ++;
                    continue;
                }

                if (bodylen >
                        OPENLI_RAWIP_BATCH_MAX_BYTES - 2U - slot->msglen) {
                    break;
                }

                if (count == 0) {
                    start_index = idx;
                }

                records[count].body = slot->msgbody;
                records[count].len = slot->msglen;
                bodylen += 2U + slot->msglen;
                idx = (idx + 1) % q->capacity;
                count ++;
                checked ++;
            }

            if (count == 0) {
                break;
            }

            r = publish_rawip_batch_on_mediator_liid_RMQ_queue(
                    col->amqp_producer_state, records, count, known->liid,
                    known->queuenames[2], &(col->rmq_blocked));
            if (r <= 0) {
                return r;
            } else {
                known->raw_published += count;
            }

            col->raw_published ++;
            tag_idx = start_index;
            for (size_t i = 0; i < count; i++) {
                q->slots[tag_idx].delivtag = col->raw_published;
                tag_idx = (tag_idx + 1) % q->capacity;
            }
            col->total_raw_unacked += count;
        }
    }

    return 1;
}

static int process_all_saved_messages(coll_recv_t *col) {
    col_known_liid_t *known, *tmp;
    int r;
    uint32_t idx, i;

    HASH_ITER(hh, col->known_liids, known, tmp) {
        col_saved_queue_t *iriq = &(known->iri_queue);
        col_saved_queue_t *ccq = &(known->cc_queue);
        col_saved_queue_t *rawq = &(known->raw_queue);

        if (iriq->count > 0 && known->declared_int_rmq) {
            idx = iriq->head;
            for (i = 0; i < iriq->count; i++) {
                saved_received_data_t *slot = &(iriq->slots[idx]);
                if (slot->msgbody) {
                    r = publish_iri_on_mediator_liid_RMQ_queue(
                            col->amqp_producer_state, slot->msgbody,
                            slot->msglen, known->liid, known->queuenames[0],
                            &(col->rmq_blocked));
                    if (r < 0) {
                        disconnect_mediator_producer_RMQ(col);
                        return r;
                    }
                    known->iris_published ++;
                    col->iris_published ++;
                    slot->delivtag = col->iris_published;
                }
                idx = (idx + 1) % iriq->capacity;
            }
        }

        if (ccq->count > 0) {
            idx = ccq->head;
            for (i = 0; i < ccq->count; i++) {
                if (ccq->slots[idx].msgbody) {
                    ccq->slots[idx].delivtag = 0;
                }
                idx = (idx + 1) % ccq->capacity;
            }
        }

        if (rawq->count > 0) {
            idx = rawq->head;
            for (i = 0; i < rawq->count; i++) {
                if (rawq->slots[idx].msgbody) {
                    rawq->slots[idx].delivtag = 0;
                }
                idx = (idx + 1) % rawq->capacity;
            }
        }
    }

    col->ccs_published = 0;
    if ((r = publish_pending_cc_batches(col)) <= 0) {
        return r;
    }

    col->raw_published = 0;
    if ((r = publish_pending_raw_batches(col)) <= 0) {
        return r;
    }

    col->queue_full = 0;
    return 1;
}

/** Processes an intercept record received from a collector and inserts
 *  it into the appropriate mediator-internal LIID queue.
 *
 *  @param col      The state object for this collector receive thread
 *  @param msgbody  A pointer to the start of the received record
 *  @param msglen   The length of the received record, in bytes
 *  @param msgtype  The record type (e.g. CC, IRI, etc).
 *
 *  @return 1 if the record is processed successfully, 0 if an error
 *          occurs.
 */
static int process_received_data(coll_recv_t *col, uint8_t *msgbody,
        uint16_t msglen, openli_proto_msgtype_t msgtype) {

    unsigned char liidstr[1024];
    uint16_t liidlen;
    col_known_liid_t *known;

    extract_liid_from_exported_msg(msgbody, msglen, liidstr, 65536, &liidlen);

    if (liidlen > 2) {
        liidlen -= 2;
    } else {
        return 0;
    }

    if (msgtype == OPENLI_PROTO_ETSI_CC || msgtype == OPENLI_PROTO_ETSI_IRI) {
        msgbody += (liidlen + 2);
        msglen -= (liidlen + 2);
    }

    known = collrecv_save_message(col, liidstr, liidlen, msgbody, msglen,
            msgtype);
    if (known == NULL) {
        increment_col_drop_counter(col);
        col->queue_full = 1;
        return 0;
    }

    return _process_received_data(col, msgbody, msglen, msgtype, known);
}

/** Reads and processes a message from the collector that this thread
 *  is responsible for.
 *
 *  @param col      The state object for this collector receive thread
 *  @param mev      The epoll event for the connection to the collector
 *
 *  @return -1 if an error occurs, 0 otherwise
 */
static int receive_collector(coll_recv_t *col, openli_epoll_ev_t *mev) {

    uint8_t *msgbody = NULL;
    uint16_t msglen = 0;
    uint64_t internalid;
    int total_recvd = 0;
    openli_proto_msgtype_t msgtype;
    int r;
    int force_break = 0;

    /* An epoll read event fired for our collector connection, so there
     * should be at least one message for us to read.
     *
     * But if our internal RMQ is broken then we should try to avoid reading
     * it, because we'll just have to throw it away.
     */
    if (col->amqp_producer_state == NULL) {
        return 0;
    }
    if (col->queue_full) {
        goto processacks;
    }

    do {
        /* Read the next available message -- see netcomms.c for the
         * implementation of these methods */
        if (mev->fdtype == OPENLI_EPOLL_COL_RMQ) {
            msgtype = receive_RMQ_buffer(col->incoming_rmq, col->amqp_state,
                    &msgbody, &msglen, &internalid);
        } else {
            msgtype = receive_net_buffer(col->incoming, &msgbody,
                        &msglen, &internalid);
        }

        if (msgtype < 0) {
            /* check for TLS setting mismatch */
            if (!col->using_tls &&
                    col->incoming->appendptr >= col->incoming->buf + 3 &&
                    col->incoming->buf[0] == 0x16 &&
                    col->incoming->buf[1] == 0x03) {
                col->tcp_status = OPENLI_DEST_STATE_ERR_TLS;
                snprintf(col->tcp_lasterror, sizeof(col->tcp_lasterror),
                        "etsitls setting mismatch between mediator and collector");
            } else if (col->tcp_status == OPENLI_DEST_STATE_CONNECTED) {
                col->tcp_status = OPENLI_DEST_STATE_ERR_DECODE;
                snprintf(col->tcp_lasterror, sizeof(col->tcp_lasterror),
                        "protocol error when decoding message");
            }

            if (col->disabled_log == 0) {
                nb_log_receive_error(msgtype);
                logger(LOG_INFO, "OpenLI Mediator: error receiving message from collector %s.", col->ipaddr);
            }
            if (mev->fdtype == OPENLI_EPOLL_COL_RMQ) {
                destroy_rmq_colev(col);
                return 0;
            }
            return -1;
        }

        total_recvd += msglen;
        switch(msgtype) {
            case OPENLI_PROTO_DISCONNECT:
                if (col->disabled_log == 0) {
                    logger(LOG_INFO, "OpenLI Mediator: received disconnect message from collector %s", col->ipaddr);
                }
                return -1;
            case OPENLI_PROTO_NO_MESSAGE:
            case OPENLI_PROTO_HEARTBEAT:
                /* Heartbeats are periodically sent to ensure that RMQ doesn't
                 * kill our connection for being too idle -- they don't
                 * serve any actual messaging purpose so we can just read them
                 * and discard them.
                 */
                break;
            case OPENLI_PROTO_COLLECTOR_FORWARDER_HELLO:
                if (process_fwd_hello(col, msgbody, msglen) < 0) {
                    return -1;
                }
                break;
            case OPENLI_PROTO_RAWIP_SYNC:
            case OPENLI_PROTO_RAWIP_CC:
            case OPENLI_PROTO_RAWIP_IRI:
            case OPENLI_PROTO_ETSI_CC:
            case OPENLI_PROTO_ETSI_IRI:
                /* Intercept record -- process it appropriately */
                if ((r = process_received_data(col, msgbody, msglen, msgtype))
                                        < 0) {
                    return -1;
                }
                if (r == 0 && col->amqp_producer_state == NULL) {
                    // rabbitmq broke down, don't try to process any more
                    // data until it comes back
                    force_break = 1;
                }
                break;
            default:
                /* Unexpected message type, probably OK to just ignore... */
                break;
        }
    } while (force_break == 0 && msgtype != OPENLI_PROTO_NO_MESSAGE &&
                    total_recvd < MAX_COLL_RECV && !col->queue_full);


processacks:
    if (col->amqp_producer_state) {
        if (publish_pending_cc_batches(col) < 0) {
            disconnect_mediator_producer_RMQ(col);
        }
    }
    if (col->amqp_producer_state) {
        if (publish_pending_raw_batches(col) < 0) {
            disconnect_mediator_producer_RMQ(col);
        }
    }

    if (col->amqp_producer_state &&
            COLL_OUTSTANDING_PUB_CONFIRMS(col) &&
            consume_mediator_RMQ_producer_acks(col) == 0) {
        /* RMQ failed to acknowledge everything we published, have to
         * reconnect and re-publish
         */
        disconnect_mediator_producer_RMQ(col);
    }

    /* We use a cap of MAX_COLL_RECV bytes per receive method call so that
     * we can periodically go back and check for "halt" messages etc. even
     * when the receive socket is getting hammered.
     */

    return 0;

}

static void reset_latest_record_counts(coll_recv_t *col) {
    col_known_liid_t *known, *tmp;
    HASH_ITER(hh, col->known_liids, known, tmp) {
        known->last_logged_iris_dropped = known->iris_dropped;
        known->last_logged_iris_received = known->iris_received;
        known->last_logged_iris_published = known->iris_published;
        known->last_logged_ccs_dropped = known->ccs_dropped;
        known->last_logged_ccs_received = known->ccs_received;
        known->last_logged_ccs_published = known->ccs_published;
        known->last_logged_raw_dropped = known->raw_dropped;
        known->last_logged_raw_received = known->raw_received;
        known->last_logged_raw_published = known->raw_published;
    }
}

static void log_latest_record_counts(coll_recv_t *col) {

    col_known_liid_t *known, *tmp;
    uint64_t delta_iris_dropped, delta_ccs_dropped, delta_iris_received;
    uint64_t delta_ccs_received, delta_iris_published, delta_ccs_published;
    uint64_t delta_raw_dropped, delta_raw_published, delta_raw_received;

    HASH_ITER(hh, col->known_liids, known, tmp) {
        delta_iris_dropped =
                known->iris_dropped - known->last_logged_iris_dropped;
        delta_ccs_dropped =
                known->ccs_dropped - known->last_logged_ccs_dropped;
        delta_raw_dropped =
                known->raw_dropped - known->last_logged_raw_dropped;
        delta_iris_received =
                known->iris_received - known->last_logged_iris_received;
        delta_ccs_received =
                known->ccs_received - known->last_logged_ccs_received;
        delta_raw_received =
                known->raw_received - known->last_logged_raw_received;
        delta_iris_published =
                known->iris_published - known->last_logged_iris_published;
        delta_ccs_published =
                known->ccs_published - known->last_logged_ccs_published;
        delta_raw_published =
                known->raw_published - known->last_logged_raw_published;

        if (delta_iris_dropped == 0 && delta_ccs_dropped == 0 &&
                delta_iris_published == 0 && delta_ccs_published == 0 &&
                delta_iris_received == 0 && delta_ccs_received == 0 &&
                delta_raw_received == 0 && delta_raw_published == 0 &&
                delta_raw_dropped == 0 && known->raw_queue.count == 0 &&
                known->iri_queue.count == 0 && known->cc_queue.count == 0) {
            continue;
        }

        logger(LOG_INFO,
                "OpenLI Mediator: Intercept records for LIID %s received from collector %s in the last %u seconds",
                known->liid, col->uuidstr, col->record_count_frequency);
        if (delta_ccs_received > 0 || delta_ccs_published > 0 ||
                delta_ccs_dropped > 0 || known->cc_queue.count > 0 ||
                delta_iris_received > 0 || delta_iris_published > 0 ||
                delta_iris_dropped > 0 || known->iri_queue.count > 0) {
            logger(LOG_INFO,
                    "Coll Recv %s:%s: IRI rx=%lu (%lu) pub=%lu (%lu) drop=%lu (%lu) inq=%u",
                    known->liid, col->uuidstr,
                    delta_iris_received, known->iris_received,
                    delta_iris_published, known->iris_published,
                    delta_iris_dropped, known->iris_dropped,
                    known->iri_queue.count);
            logger(LOG_INFO,
                    "Coll Recv %s:%s: CC rx=%lu (%lu) pub=%lu (%lu) drop=%lu (%lu) inq=%u",
                    known->liid, col->uuidstr,
                    delta_ccs_received, known->ccs_received,
                    delta_ccs_published, known->ccs_published,
                    delta_ccs_dropped, known->ccs_dropped,
                    known->cc_queue.count);
        }

        if (delta_raw_received > 0 || delta_raw_published > 0 ||
                delta_raw_dropped > 0 || known->raw_queue.count > 0) {
            logger(LOG_INFO,
                    "Coll Recv %s:%s: RAW rx=%lu (%lu) pub=%lu (%lu) drop=%lu (%lu) inq=%u",
                    known->liid, col->uuidstr,
                    delta_raw_received, known->raw_received,
                    delta_raw_published, known->raw_published,
                    delta_raw_dropped, known->raw_dropped,
                    known->raw_queue.count);
        }

        known->last_logged_iris_dropped = known->iris_dropped;
        known->last_logged_iris_received = known->iris_received;
        known->last_logged_iris_published = known->iris_published;
        known->last_logged_ccs_dropped = known->ccs_dropped;
        known->last_logged_ccs_received = known->ccs_received;
        known->last_logged_ccs_published = known->ccs_published;
        known->last_logged_raw_dropped = known->raw_dropped;
        known->last_logged_raw_received = known->raw_received;
        known->last_logged_raw_published = known->raw_published;
    }

}

/** Handler method for any file descriptors or timers that are reported as
 *  "ready" by epoll.
 *
 * @param col       The state object for this collector receive thread
 * @param ev        The generic epoll event for the fd or timer that is ready
 *
 * @return -1 if an error occurs, 0 otherwise.
 */
static int collector_thread_epoll_event(coll_recv_t *col,
        struct epoll_event *ev) {

    openli_epoll_ev_t *mev = (openli_epoll_ev_t *)(ev->data.ptr);
    int ret = 0;

    switch(mev->fdtype) {
        case OPENLI_EPOLL_SIGCHECK_TIMER:
            /* Time to check for control messages -- fires once per second */
            if (ev->events & EPOLLIN) {
                ret = 1;
            } else {
                logger(LOG_INFO,
                        "OpenLI Mediator: main epoll timer has failed in collector thread for %s",
                        col->ipaddr);
                ret = -1;
            }
            break;
        case OPENLI_EPOLL_STATS_TIMER:
            halt_openli_timer(mev);
            consume_mediator_RMQ_producer_acks(col);
            log_latest_record_counts(col);

            if (start_openli_timer(mev, col->record_count_frequency) < 0) {
                logger(LOG_INFO, "OpenLI Mediator: unable to reset statistic output timer in collector thread for %s: %s", col->ipaddr, strerror(errno));
                ret = -1;
            } else {
                ret = 0;
            }
            break;

        case OPENLI_EPOLL_QUEUE_EXPIRE_TIMER:
            /* Time to purge any state for inactive LIIDs */
            halt_openli_timer(mev);

            remove_expired_liid_queues(col);

            if (start_openli_timer(mev, 120) < 0) {
                logger(LOG_INFO, "OpenLI Mediator: unable to reset queue expiry timer in collector thread for %s: %s", col->ipaddr, strerror(errno));
                ret =  -1;
            } else {
                ret = 1;
            }
            break;

        case OPENLI_EPOLL_COLLECTOR_HANDSHAKE:
            /* A socket with an incomplete SSL handshake is active -- try
             * to complete the handshake.
             */
            ret = continue_collector_handshake(col, mev);
            if (ret == -1) {
                return -1;
            }
            break;
        case OPENLI_EPOLL_COLLECTOR:
        case OPENLI_EPOLL_COL_RMQ:
            if (ev->events & EPOLLRDHUP) {
                if (mev->fdtype == OPENLI_EPOLL_COL_RMQ) {
                    /* RMQ failed, but no need to trash the whole thread */
                    col->rmq_status = OPENLI_RMQ_STATE_DISCONNECTED;
                    snprintf(col->rmq_lasterror, sizeof(col->rmq_lasterror),
                            "connection closed by remote peer");
                    mediator_flag_status_change();
                    destroy_rmq_colev(col);
                    ret = 0;
                } else {
                    ret = -1;
                }
            } else if (ev->events & EPOLLIN) {
                /* Data is readable from our collector socket / RMQ */
                ret = receive_collector(col, mev);
            }
            break;
        /* TODO handle timer for expired signature request to provisioner */
        default:
            logger(LOG_INFO,
                    "OpenLI Mediator: invalid epoll event type %d seen in collector thread for %s", mev->fdtype, col->ipaddr);
            ret = -1;

    }
    return ret;
}

/** Destroys the state for a collector receive thread and frees any
 *  allocated memory.
 *
 *  @param col      The state object for this collector receive thread
 */
static void cleanup_collector_thread(coll_recv_t *col) {
    col_known_liid_t *known, *tmp;

    if (col->colev) {
        remove_openli_fdevent(col->colev);
    }
    if (col->incoming) {
        destroy_net_buffer(col->incoming, NULL);
    }
    if (col->amqp_producer_state) {
        amqp_destroy_connection(col->amqp_producer_state);
    }

    destroy_rmq_colev(col);
    if (col->ssl) {
        SSL_free(col->ssl);
    }

    if (col->internalpass) {
        free(col->internalpass);
    }
    HASH_ITER(hh, col->known_liids, known, tmp) {
        if (known->liid) {
            free(known->liid);
        }
        if (known->queuenames[0]) {
            free((void *)known->queuenames[0]);
        }
        if (known->queuenames[1]) {
            free((void *)known->queuenames[1]);
        }
        if (known->queuenames[2]) {
            free((void *)known->queuenames[2]);
        }
        destroy_liid_saved_queue(&known->cc_queue);
        destroy_liid_saved_queue(&known->iri_queue);
        destroy_liid_saved_queue(&known->raw_queue);
        HASH_DELETE(hh, col->known_liids, known);
        free(known);
    }

    if (col->ipaddr && col->forwarder_id >= 0) {
        logger(LOG_INFO, "OpenLI mediator: exiting collector thread %d for %s",
                col->forwarder_id, col->ipaddr);
        logger(LOG_INFO,
                "OpenLI mediator: dropped %lu records from collector %s:%d",
                col->dropped_recs, col->ipaddr, col->forwarder_id);
    }

    if (col->ipaddr) {
        free(col->ipaddr);
    }

}

static inline void move_thread_into_error_state(coll_recv_t *col, uint8_t log) {

    if (col->colev) {
        remove_openli_fdevent(col->colev);
        col->colev = NULL;
    }
    if (col->rmq_colev) {
        destroy_rmq_colev(col);
    }
    if (log && col->disabled_log == 0) {
        logger(LOG_INFO, "OpenLI Mediator: collector thread %d for %s is now inactive", col->tid, col->ipaddr);
    }
    col->was_dropped = 1;
    col->disabled_log = 1;
    if (col->tcp_status == OPENLI_DEST_STATE_CONNECTED) {
        col->tcp_status = OPENLI_DEST_STATE_DISCONNECTED;
    }
    mediator_flag_status_change();

}

/** pthread_create() callback to start a collector receive thread
 *
 *  @param params       The state object for this collector receive thread (as
 *                      a void pointer)
 *
 *  @return NULL when the thread exits
 */
static void *start_collector_thread(void *params) {

    coll_recv_t *col = (coll_recv_t *)params;
    int is_halted = 0, i, r;
    col_thread_msg_t msg;
    int epoll_fd = -1, timerexpired, nfds;
    openli_epoll_ev_t *timerev, *queuecheck = NULL, *rectimerev = NULL;
    struct epoll_event evs[64];

    if (col->ipaddr == NULL) {
        logger(LOG_INFO, "OpenLI Mediator: started collector thread for NULL collector IP??");
        pthread_exit(NULL);
    }
    /* Save frequently read fields from parent config so we don't have to
     * lock it frequently for reading. We'll get a RELOAD message when
     * we need to check if these values may have changed.
     */
    lock_med_collector_config(col->parentconfig);
    if (col->parentconfig->rmqconf) {
        col->rmq_hb_freq = col->parentconfig->rmqconf->heartbeatFreq;
        col->internalpass = strdup(col->parentconfig->rmqconf->internalpass);
    }
    col->record_count_frequency = col->parentconfig->record_count_frequency;
    unlock_med_collector_config(col->parentconfig);

    epoll_fd = epoll_create1(0);

    timerev = col->colev = col->rmq_colev = NULL;
    col->incoming = NULL;

    logger(LOG_INFO, "OpenLI Mediator: starting new collector thread for %s",
            col->ipaddr);

    /* timerev is used to regularly break from epoll_wait() so we can check
     * for incoming messages on our control socket.
     */
    timerev = create_openli_timer(epoll_fd, NULL, OPENLI_EPOLL_SIGCHECK_TIMER, 0);
    if (timerev == NULL) {
        logger(LOG_INFO, "OpenLI Mediator: failed to create main loop timer in collector thread for %s", col->ipaddr);
        goto threadexit;
    }

    queuecheck = create_openli_timer(epoll_fd, NULL,
            OPENLI_EPOLL_QUEUE_EXPIRE_TIMER, 60);

    rectimerev = create_openli_timer(epoll_fd, NULL,
            OPENLI_EPOLL_STATS_TIMER, col->record_count_frequency);

    col->epoll_fd = epoll_fd;
    while (!is_halted) {
        /* Check for messages on the control socket */
        if (libtrace_message_queue_try_get(&(col->in_main), (void *)&msg) !=
                LIBTRACE_MQ_FAILED) {

            if (msg.type == MED_COLL_MESSAGE_HALT) {
                /* Parent thread has told us to exit asap */
                is_halted = 1;
                continue;
            }

            if (msg.type == MED_COLL_MESSAGE_RELOAD) {
                /* Parent thread has reloaded the shared configuration, so
                 * we need to update our local copies of these values.
                 */
                lock_med_collector_config(col->parentconfig);

                /* TODO handle change in mediator ID ? */

                if (strcmp(col->internalpass,
                        col->parentconfig->rmqconf->internalpass) != 0) {

                    if (col->internalpass) {
                        free(col->internalpass);
                    }
                    if (col->parentconfig->rmqconf->internalpass) {
                        col->internalpass =
                            strdup(col->parentconfig->rmqconf->internalpass);
                    }
                    /* Need to reconnect to RMQ */
                    destroy_rmq_colev(col);
                }

                /* If our FD socket has changed TLS status, we should
                 * disconnect the current session and reconnect using
                 * the new TLS status.
                 */
                if (col->using_tls != col->parentconfig->usingtls) {
                    if (col->colev) {
                        remove_openli_fdevent(col->colev);
                        col->colev = NULL;
                    }
                }

                /* re-save rmqconf->heartbeat */
                col->rmq_hb_freq = col->parentconfig->rmqconf->heartbeatFreq;


                if (col->record_count_frequency !=
                        col->parentconfig->record_count_frequency) {
                    halt_openli_timer(rectimerev);
                    reset_latest_record_counts(col);
                    col->record_count_frequency =
                            col->parentconfig->record_count_frequency;
                    start_openli_timer(rectimerev, col->record_count_frequency);
                }
                unlock_med_collector_config(col->parentconfig);


            }

            if (msg.type == MED_COLL_MESSAGE_DISCONNECT) {
                /* A configuration change means that we need to disconnect
                 * from the collector.
                 */
                move_thread_into_error_state(col, 0);
            }

            if (msg.type == MED_COLL_MESSAGE_RECONNECT) {
                /* A collector has reconnected, so we need to shift our
                 * epoll events to the new socket.
                 */
                if (col->colev) {
                    remove_openli_fdevent(col->colev);
                    col->colev = NULL;
                }
                if (col->rmq_colev) {
                    destroy_rmq_colev(col);
                }
                col->col_fd = (int)msg.arg;
                col->was_dropped = 0;
            }

            if (msg.type == MED_COLL_LIID_WITHDRAW) {
                char *thisliid = (char *)(msg.arg);
                col_known_liid_t *flagged;
                HASH_FIND(hh, col->known_liids, thisliid, strlen(thisliid),
                        flagged);
                if (flagged) {
                    flagged->provisioner_withdrawn = 1;
                }
                free(thisliid);
            }
        }

        if (col->was_dropped) {
            usleep(100000);
            continue;
        }

        /* If we don't have epoll events for this collector AND the
         * collector is actually connected to us, then make some
         * epoll events for both the plain socket and RMQ (if enabled).
         */
        if (col->colev == NULL && col->col_fd != -1) {
            col->colev = prepare_collector_receive_fd(col, epoll_fd);
            if (col->colev == NULL) {
                move_thread_into_error_state(col, 1);
                continue;
            }
        }

        /* Prepare our local RMQ state for emitting records for the LEA
         * threads to consume.
         */
        if (col->amqp_producer_state == NULL) {
            if (join_mediator_RMQ_as_producer(col) == NULL) {
                col->disabled_log = 1;
                usleep(100000);
                continue;
            }
            col->iris_published = 0;
            col->ccs_published = 0;
            col->raw_published = 0;
            r = process_all_saved_messages(col);
            if (r < 0) {
                // fatal error
                move_thread_into_error_state(col, 1);
                continue;
            } else if (r == 0) {
                // RMQ failed while sending the saved messages, retry
                continue;
            }
        }

        if (col->colev && col->colev->fdtype == OPENLI_EPOLL_COLLECTOR &&
                col->forwarder_using_rmq && col->rmq_colev == NULL) {
            col->rmq_colev = prepare_collector_receive_rmq(col, epoll_fd);
        }

        /* Start our timer to break out and check for control messages once
         * per second.
         */
        if (start_openli_timer(timerev, 1) < 0) {
            logger(LOG_INFO, "OpenLI Mediator: failed to add timer to epoll in collector thread for %s", col->ipaddr);
            break;
        }

        timerexpired = 0;
        while (!timerexpired && !is_halted) {
            /* See if there is any activity on any of our timers or fds */
            nfds = epoll_wait(epoll_fd, evs, 64, -1);
            if (nfds < 0) {
                if (errno == EINTR) {
                    continue;
                }
                logger(LOG_INFO, "OpenLI Mediator: error while waiting for epoll events in collector thread for %s: %s", col->ipaddr, strerror(errno));
                is_halted = true;
                continue;
            }

            for (i = 0; i < nfds; i++) {
                timerexpired = collector_thread_epoll_event(col, &(evs[i]));
                if (timerexpired == -1) {
                    /* We're in an error state -- disable this thread for now */
                    move_thread_into_error_state(col, 1);
                    break;
                }
                if (col->amqp_producer_state == NULL) {
                    /* We've dropped our internal RMQ session -- no point
                     * in continuing processing data / responding to timer
                     * events until we've had a change to reconnect
                     */
                     break;
                }
            }
        }
        /* If we get here, the message timer expired -- loop around and
         * check for new messages.
         */
        halt_openli_timer(timerev);
    }

threadexit:

    destroy_openli_timer(queuecheck);
    destroy_openli_timer(timerev);
    destroy_openli_timer(rectimerev);
    cleanup_collector_thread(col);

    close(epoll_fd);
    pthread_exit(NULL);

}

static void init_new_colrecv_thread(mediator_collector_t *medcol,
        int newfd, char *ipstr, coll_recv_t *head) {

    mediator_collector_config_t *config = &(medcol->config);
    coll_recv_t *newcol;
    struct timeval tv;

    gettimeofday(&tv, NULL);
    newcol = (coll_recv_t *)calloc(1, sizeof(coll_recv_t));
    newcol->parentconfig = config;

    newcol->ipaddr = strdup(ipstr);
    newcol->iplen = strlen(ipstr);
    newcol->col_fd = newfd;
    newcol->rmq_blocked = 0;
    newcol->forwarder_id = -1;
    newcol->next = NULL;
    newcol->rmq_queuename = NULL;
    newcol->creation = tv.tv_sec;
    newcol->epoll_fd = -1;
    newcol->total_iri_unacked = 0;
    newcol->total_cc_unacked = 0;
    newcol->total_raw_unacked = 0;

    newcol->iris_published = 0;
    newcol->ccs_published = 0;
    newcol->raw_published = 0;

    uuid_clear(newcol->uuid);
    newcol->uuidstr[0] = '\0';

    newcol->tcp_status = OPENLI_DEST_STATE_DISCONNECTED;
    newcol->tcp_lasterror[0] = '\0';
    newcol->rmq_status = OPENLI_RMQ_STATE_DISABLED;
    newcol->rmq_lasterror[0] = '\0';

    if (head) {
        newcol->head = head;
        head->tail->next = newcol;
        newcol->prev = head->tail;
        head->tail = newcol;
    } else {
        newcol->head = newcol;
        newcol->prev = NULL;
        HASH_ADD_KEYPTR(hh, medcol->threads, newcol->ipaddr, newcol->iplen,
                newcol);
    }
    newcol->tail = newcol;


    libtrace_message_queue_init(&(newcol->in_main),
            sizeof(col_thread_msg_t));

    newcol->zmq_ctxt = medcol->zmq_ctxt;

    pthread_create(&(newcol->tid), NULL, start_collector_thread, newcol);
}

/** Accepts a connection from a collector and spawns a new collector
 *  receive thread for that collector.
 *
 *  @param medcol       The shared config for all collector receive threads
 *  @param listenfd     The listening file descriptor that the connection
 *                      arrived on
 *
 *  @return -1 if an error occurs, otherwise returns the file descriptor
 *          for the newly accepted connection.
 */
int mediator_accept_collector_connection(mediator_collector_t *medcol,
        int listenfd, char *strbuf, size_t strbuflen) {
    int newfd = -1;
    struct sockaddr_storage saddr;
    socklen_t socklen = sizeof(saddr);
    coll_recv_t *found = NULL, *cur, *idle = NULL;

    /* Standard socket connection accept code... */
    newfd = accept(listenfd, (struct sockaddr *)&saddr, &socklen);
    fd_set_nonblock(newfd);

    if (getnameinfo((struct sockaddr *)&saddr, socklen, strbuf, strbuflen,
                0, 0, NI_NUMERICHOST) != 0) {
        logger(LOG_INFO, "OpenLI Mediator: getnameinfo error in mediator: %s.",
                strerror(errno));
    }

    if (newfd < 0) {
        return newfd;
    }

    HASH_FIND(hh, medcol->threads, strbuf, strlen(strbuf), found);

    if (found == NULL) {
        /* Never seen a connection from this collector before, so spawn
         * a new receive thread for it.
         */
        init_new_colrecv_thread(medcol, newfd, strbuf, NULL);
    } else {
        /* We've already got a thread for this collector, so this is
         * probably another forwarding thread. If this is a reconnection
         * instead, we should be able to deal with that once the forwarder
         * identifies itself but try to reuse an existing idle thread rather
         * than always creating a new one.
         */
        for (cur = found; cur != NULL; cur = cur->next) {
            if (cur->col_fd == -1) {
                idle = cur;
                break;
            }
        }

        if (idle == NULL) {
            init_new_colrecv_thread(medcol, newfd, strbuf, found);
        } else {
            col_thread_msg_t rmsg;
            memset(&rmsg, 0, sizeof(rmsg));
            rmsg.type = MED_COLL_MESSAGE_RECONNECT;
            rmsg.arg = newfd;
            libtrace_message_queue_put(&(idle->in_main), &rmsg);
        }
    }

    return newfd;
}

/** Halts all collector receive threads and waits for the threads to
 *  terminate.
 *
 *  @param medcol       The shared state for all collector receive threads
 */
void mediator_disconnect_all_collectors(mediator_collector_t *medcol) {

    coll_recv_t *col, *tmp, *tofree;

    /* Send a halt message to all known threads, then use pthread_join() to
     * block until each thread exits.
     */
    HASH_ITER(hh, medcol->threads, col, tmp) {
        col_thread_msg_t end_msg;

        HASH_DELETE(hh, medcol->threads, col);
        while (col != NULL) {
            memset(&end_msg, 0, sizeof(end_msg));
            end_msg.type = MED_COLL_MESSAGE_HALT;
            end_msg.arg = 0;
            libtrace_message_queue_put(&(col->in_main), &end_msg);

            pthread_join(col->tid, NULL);
            libtrace_message_queue_destroy(&(col->in_main));
            tofree = col;
            col = col->next;
            free(tofree);
        }
    }
}

/** Walks the set of collector receive threads and removes any threads
 *  that are duplicates of another forwarding thread connection.
 *
 *  This is intended to handle cases where a collector re-connects to
 *  us and so we therefore create a new set of receive threads, but the
 *  old threads have not been removed.
 *
 *  In theory, the oldest threads should be closer to the head of the
 *  list of threads for each collector IP address so we should be able
 *  to do the bulk of the "cleaning" work with a single iteration.
 */
void mediator_clean_collectors(mediator_collector_t *medcol) {

    coll_recv_t *col, *tmp, *iter, *tofree, *found, *seensofar, *newtail;
    coll_recv_t *newhead, *oldhead, *oldtail;
    struct timeval tv;
    col_thread_msg_t end_msg;
    coll_recv_t **to_add = NULL;
    int toadd_ind = 0, i;

    gettimeofday(&tv, NULL);

    if (HASH_COUNT(medcol->threads) > 0) {
        to_add = calloc(HASH_COUNT(medcol->threads), sizeof(coll_recv_t *));
    }

    HASH_ITER(hh, medcol->threads, col, tmp) {
        seensofar = NULL;
        newhead = col->head;
        newtail = col->tail;
        oldhead = col->head;
        oldtail = col->tail;
        iter = col;

        while (iter) {
            tofree = NULL;

            if (iter->forwarder_id >= 0) {

                HASH_FIND(hh_ssf, seensofar, &(iter->forwarder_id),
                        sizeof(iter->forwarder_id), found);
                if (found) {
                    /* already have an entry for this forwarding thread ID, so
                     * let's mark the oldest thread for removal -- it should
                     * be the one in 'found', but let's compare the creation
                     * times just to be sure.
                     */
                    if (found->creation < iter->creation) {
                        HASH_REPLACE(hh_ssf, seensofar, forwarder_id,
                                sizeof(iter->forwarder_id), iter, tofree);
                    } else {
                        tofree = iter;
                    }
                } else {
                    HASH_ADD(hh_ssf, seensofar, forwarder_id,
                            sizeof(iter->forwarder_id), iter);
                }
            } else {
                /* don't reap all threads for a particular collector as
                 * we may need to keep one around to report the error that
                 * caused them to fail
                 */
                if (iter->was_dropped && (iter != col || iter->next != NULL)) {
                    tofree = iter;
                }
            }

            iter = iter->next;
            if (tofree == NULL) {
                /* This receive thread is fine, keep it around for now */
                continue;
            }

            if (tofree->prev) {
                tofree->prev->next = tofree->next;
            }

            if (tofree->next) {
                tofree->next->prev = tofree->prev;
            }

            if (newtail == tofree) {
                newtail = tofree->prev;
            }

            if (newhead == tofree) {
                newhead = tofree->next;
            }

            memset(&end_msg, 0, sizeof(end_msg));
            end_msg.type = MED_COLL_MESSAGE_HALT;
            end_msg.arg = 0;
            libtrace_message_queue_put(&(tofree->in_main), &end_msg);

            pthread_join(tofree->tid, NULL);
            libtrace_message_queue_destroy(&(tofree->in_main));

            if (tofree == col && newhead != oldhead) {
                /* we are removing the head, so we need
                 * to remove this collector entry from the threads hash map
                 * before we free it */
                HASH_DELETE(hh, medcol->threads, tofree);
            }
            free(tofree);
        }

        HASH_CLEAR(hh_ssf, seensofar);
        /* If the head or tail of the list has changed, we need to
         * update the shortcut pointers within every single list entry, hence
         * a second iteration here.
         */

        if (newhead == oldhead && newtail == oldtail) {
            continue;
        }

        if (newhead == NULL && newtail == NULL) {
            continue;
        }

        assert (newhead != NULL);

        iter = newhead;

        /* If we have removed the head of the list, then we need to
         * update the threads hashmap to point to the new head.
         */
        if (newhead != oldhead) {
            to_add[toadd_ind] = newhead;
            toadd_ind ++;
        }

        while (iter) {
            if (newhead) {
                iter->head = newhead;
            }
            if (newtail) {
                iter->tail = newtail;
            }
            iter = iter->next;
        }
    }

    for (i = 0; i < toadd_ind; i++) {
        HASH_ADD_KEYPTR(hh, medcol->threads, to_add[i]->ipaddr,
                to_add[i]->iplen, to_add[i]);
    }

    if (to_add) {
        free(to_add);
    }
}

// vim: set sw=4 tabstop=4 softtabstop=4 expandtab :
