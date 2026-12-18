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

#include "config.h"

#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <libwandder.h>
#include <libwandder_etsili.h>
#include <libtrace_parallel.h>

#include "logger.h"
#include "collector.h"
#include "collector_publish.h"
#include "etsili_core.h"
#include "ipcc.h"

inline openli_cc_prefix_filter_t *lookup_cc_prefix_filter(
        colthread_local_t *loc, char *liid) {

    cc_prefix_exclusion_map_t *found;

    if (loc->ipcc_filters == NULL || liid == NULL) {
        return NULL;
    }

    if (loc->last_ipcc_filter_liid &&
            (loc->last_ipcc_filter_liid == liid ||
             strcmp(loc->last_ipcc_filter_liid, liid) == 0)) {
        return loc->last_ipcc_filter;
    }

    HASH_FIND(hh, loc->ipcc_filters, liid, strlen(liid), found);

    if (loc->last_ipcc_filter_liid) free(loc->last_ipcc_filter_liid);
    loc->last_ipcc_filter_liid = strdup(liid);

    if (found) {
        loc->last_ipcc_filter = found->cc_exclude;
        return found->cc_exclude;
    }
    loc->last_ipcc_filter = NULL;
    return NULL;
}

static inline int suppress_cc(openli_cc_prefix_filter_t *flt,
        int family, packet_info_t *pinfo) {
    void *src, *dst;

    if (!flt) return 0;
    if (family == AF_INET) {
        src = &(((struct sockaddr_in *)&pinfo->srcip)->sin_addr.s_addr);
        dst = &(((struct sockaddr_in *)&pinfo->destip)->sin_addr.s_addr);
    } else {
        src = &(((struct sockaddr_in6 *)&pinfo->srcip)->sin6_addr.s6_addr);
        dst = &(((struct sockaddr_in6 *)&pinfo->destip)->sin6_addr.s6_addr);
    }
    return openli_cc_prefix_filter_match(flt, family, src) ||
            openli_cc_prefix_filter_match(flt, family, dst);
}


static inline static_ipcache_t *find_static_cached(prefix_t *prefix,
        colthread_local_t *loc) {

    static_ipcache_t *found;
    HASH_FIND(hh, loc->staticcache, prefix, sizeof(prefix_t), found);

    if (found) {
        /* Push it back to the front of the queue so it doesn't expire */
        HASH_DELETE(hh, loc->staticcache, found);
        HASH_ADD_KEYPTR(hh, loc->staticcache, &(found->prefix),
                sizeof(prefix_t), found);
    }
    return found;

}

static inline int add_static_cached(prefix_t *prefix, patricia_node_t *pnode,
        colthread_local_t *loc) {

    static_ipcache_t *ent, *tmp;

    ent = (static_ipcache_t *)malloc(sizeof(static_ipcache_t));
    memcpy(&(ent->prefix), prefix, sizeof(prefix_t));
    ent->pnode = pnode;

    HASH_ADD_KEYPTR(hh, loc->staticcache, &(ent->prefix), sizeof(prefix_t),
            ent);

    if (HASH_COUNT(loc->staticcache) >= 1000000) {
        HASH_ITER(hh, loc->staticcache, ent, tmp) {
            HASH_DELETE(hh, loc->staticcache, ent);
            free(ent);
            break;
        }
    }
    return 0;
}

static inline int lookup_dynamic_v4_subnets(struct sockaddr *cmp,
        libtrace_packet_t *pkt, uint8_t dir, colthread_local_t *loc,
        packet_info_t *pinfo, struct timeval *tv) {

    patricia_node_t *pnode = NULL;
    openli_cc_prefix_filter_t *cc_exclude = NULL;
    prefix_t prefix;
    struct sockaddr_in *in = (struct sockaddr_in *)cmp;
    openli_export_recv_t *msg;
    int matched = 0;

    memset(&prefix, 0, sizeof(prefix_t));
    memcpy(&(prefix.add.sin), &(in->sin_addr), 4);
    prefix.bitlen = 32;
    prefix.family = AF_INET;
    prefix.ref_count = 0;

    pnode = patricia_search_best2(loc->dynamicv4ranges, &prefix, 1);
    while (pnode) {
        liid_set_t **all, *sliid, *tmp;

        all = (liid_set_t **)(&(pnode->data));
        HASH_ITER(hh, *all, sliid, tmp) {
            ipsession_t *matchsess;
            HASH_FIND(hh, loc->activedynamicsubnets, sliid->key,
                    sliid->keylen, matchsess);
            if (!matchsess) {
                logger(LOG_INFO,
                        "OpenLI: matched an IP range for intercept %s but this is not present in activedynamicsubnets",
                        sliid->key);
            } else {
                if (matchsess->common.tomediate ==
                        OPENLI_INTERCEPT_OUTPUTS_IRIONLY) {
                    continue;
                }

                if (tv->tv_sec < matchsess->common.tostart_time) {
                    continue;
                }

                if (matchsess->common.toend_time > 0 &&
                        tv->tv_sec >= matchsess->common.toend_time) {
                    continue;
                }

                if (matchsess->common.liid) {
                    cc_exclude = lookup_cc_prefix_filter(loc,
                            matchsess->common.liid_key);
                    if (suppress_cc(cc_exclude, AF_INET, pinfo)) {
                            continue;
                    }
                }

                matched ++;
                if (matchsess->common.targetagency == NULL ||
                        strcmp(matchsess->common.targetagency, "pcapdisk") == 0)
                {
                    msg = create_rawip_cc_job(matchsess->common.liid_key,
                            matchsess->common.destid, pkt);
                } else if (matchsess->accesstype ==
                        INTERNET_ACCESS_TYPE_MOBILE) {

                    msg = create_epscc_job_from_ip(matchsess->cin,
                            matchsess->common.liid, matchsess->common.destid,
                            pkt, dir, matchsess->common.authcc,
                            matchsess->common.delivcc);

                } else {
                    msg = create_ipcc_job(matchsess->cin,
                        matchsess->common.liid, matchsess->common.destid, pkt,
                        dir, matchsess->common.authcc,
                        matchsess->common.delivcc);
                }

                publish_openli_msg_buffered(loc,
                        matchsess->common.seqtrackerid, msg);
            }
        }
        pnode = pnode->parent;
    }
    return matched;
}

static inline int lookup_static_ranges(struct sockaddr *cmp,
        int family, libtrace_packet_t *pkt, uint8_t dir,
        colthread_local_t *loc, packet_info_t *pinfo, struct timeval *tv) {

    int matched = 0;
    patricia_node_t *pnode = NULL;
    prefix_t prefix;
    openli_export_recv_t *msg;
    static_ipcache_t *cached = NULL;
    openli_cc_prefix_filter_t *cc_exclude = NULL;

    memset(&prefix, 0, sizeof(prefix_t));

    if (family == AF_INET) {
        struct sockaddr_in *in = (struct sockaddr_in *)cmp;
        memcpy(&(prefix.add.sin), &(in->sin_addr), 4);
        prefix.bitlen = 32;
        prefix.family = AF_INET;
        prefix.ref_count = 0;
    } else {
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)cmp;
        memcpy(&(prefix.add.sin6), &(in6->sin6_addr), 16);
        prefix.bitlen = 128;
        prefix.family = AF_INET6;
        prefix.ref_count = 0;
    }


    //cached = find_static_cached(&prefix, loc);
    if (cached) {
        pnode = cached->pnode;
    } else {
        if (family == AF_INET) {
            pnode = patricia_search_best2(loc->staticv4ranges, &prefix, 1);
        } else {
            pnode = patricia_search_best2(loc->staticv6ranges, &prefix, 1);
        }
        //add_static_cached(&prefix, pnode, loc);
    }

    while (pnode) {
        liid_set_t **all, *sliid, *tmp2;

        all = (liid_set_t **)(&(pnode->data));
        HASH_ITER(hh, *all, sliid, tmp2) {
            staticipsession_t *matchsess;
            HASH_FIND(hh, loc->activestaticintercepts, sliid->key,
                    sliid->keylen, matchsess);
            if (!matchsess) {
                logger(LOG_INFO,
                        "OpenLI: matched an IP range for intercept %s but this is not present in activestaticintercepts",
                        sliid->key);
            } else {
                if (matchsess->common.tomediate ==
                        OPENLI_INTERCEPT_OUTPUTS_IRIONLY) {
                    continue;
                }

                if (tv->tv_sec < matchsess->common.tostart_time) {
                    continue;
                }

                if (matchsess->common.toend_time > 0 &&
                        tv->tv_sec >= matchsess->common.toend_time) {
                    continue;
                }

                if (matchsess->common.liid) {
                    cc_exclude = lookup_cc_prefix_filter(loc,
                            matchsess->common.liid_key);
                    if (suppress_cc(cc_exclude, family, pinfo)) {
                            continue;
                    }
                }

                matched ++;
                if (matchsess->common.targetagency == NULL ||
                        strcmp(matchsess->common.targetagency, "pcapdisk") == 0)
                {
                    msg = create_rawip_cc_job(matchsess->common.liid_key,
                            matchsess->common.destid, pkt);
                } else {
                    msg = create_ipcc_job(matchsess->cin,
                        matchsess->common.liid, matchsess->common.destid, pkt,
                        dir, matchsess->common.authcc,
                        matchsess->common.delivcc);
                }

                publish_openli_msg_buffered(loc,
                        matchsess->common.seqtrackerid, msg);
            }
        }
        pnode = pnode->parent;
    }
    return matched;
}

static void singlev6_conn_contents(struct sockaddr_in6 *cmp,
        colthread_local_t *loc, int *matched, libtrace_packet_t *pkt,
        packet_info_t *pinfo, struct timeval *tv, uint8_t dir) {

    patricia_node_t *pnode = NULL;
    prefix_t prefix;
    openli_export_recv_t *msg;
    ipv6_target_t *tgt;
    ipsession_t *sess;
    openli_cc_prefix_filter_t *cc_exclude = NULL;
    ipv6_target_key_t key;

    memset(&prefix, 0, sizeof(prefix_t));
    memcpy(&(prefix.add.sin6), &(cmp->sin6_addr), 16);
    prefix.bitlen = 128;
    prefix.family = AF_INET6;
    prefix.ref_count = 0;

    pnode = patricia_search_best2(loc->dynamicv6ranges, &prefix, 1);

    while (pnode) {
        liid_set_t **all, *sliid, *tmp2;
        memset(&key, 0, sizeof(key));
        if (pnode->prefix) {
            memcpy(key.address, &(pnode->prefix->add.sin6), 16);
            key.prefixlen = pnode->prefix->bitlen;
        }
        HASH_FIND(hh, loc->activeipv6intercepts, &key, sizeof(key), tgt);

        all = (liid_set_t **)(&(pnode->data));
        HASH_ITER(hh, *all, sliid, tmp2) {
            if (!tgt) {
                logger(LOG_INFO,
                        "OpenLI: matched an IPv6 range for intercept %s but this intercept is not present in activeipv6intercepts?",
                        sliid->key);
            } else {
                HASH_FIND(hh, tgt->intercepts, sliid->key, sliid->keylen, sess);
                if (sess) {
                    if (sess->common.tomediate ==
                            OPENLI_INTERCEPT_OUTPUTS_IRIONLY) {
                        continue;
                    }

                    if (tv->tv_sec < sess->common.tostart_time) {
                        continue;
                    }

                    if (sess->common.toend_time > 0 && tv->tv_sec >=
                            sess->common.toend_time) {
                        continue;
                    }

                    if (sess->common.liid) {
                        cc_exclude = lookup_cc_prefix_filter(loc,
                                sess->common.liid_key);
                        if (suppress_cc(cc_exclude, AF_INET6, pinfo)) {
                            continue;
                        }
                    }

                    *matched = ((*matched) + 1);
                    if (sess->common.targetagency == NULL ||
                            strcmp(sess->common.targetagency,"pcapdisk") == 0) {
                        msg = create_rawip_cc_job(sess->common.liid_key,
                                sess->common.destid, pkt);
                    } else if (sess->accesstype ==
                            INTERNET_ACCESS_TYPE_MOBILE) {

                        msg = create_epscc_job_from_ip(sess->cin,
                                sess->common.liid, sess->common.destid, pkt, dir,
                                sess->common.authcc, sess->common.delivcc);
                    } else {
                        msg = create_ipcc_job(sess->cin, sess->common.liid,
                                sess->common.destid, pkt, dir,
                                sess->common.authcc, sess->common.delivcc);
                    }
                    if (msg != NULL) {
                        publish_openli_msg_buffered(loc,
                                sess->common.seqtrackerid, msg);
                    }
                }
            }
        }
        pnode = pnode->parent;
    }
}

int ipv6_comm_contents(libtrace_packet_t *pkt, packet_info_t *pinfo,
        libtrace_ip6_t *ip UNUSED, uint32_t rem, colthread_local_t *loc) {

    struct sockaddr_in6 *cmp;
    int matched = 0;

    if (rem < sizeof(libtrace_ip6_t)) {
        /* Truncated IP header */
        logger(LOG_INFO, "OpenLI: Got IPv6 packet with truncated header?");
        return 0;
    }

    /* Check if ipsrc or ipdst match any of our active intercepts.
     * NOTE: a packet can match multiple intercepts so don't break early.
     */

    cmp = (struct sockaddr_in6 *)(&pinfo->srcip);
    singlev6_conn_contents(cmp, loc, &matched, pkt, pinfo, &pinfo->tv, 0);

    cmp = (struct sockaddr_in6 *)(&pinfo->destip);
    singlev6_conn_contents(cmp, loc, &matched, pkt, pinfo, &pinfo->tv, 1);

    matched += lookup_static_ranges((struct sockaddr *)(&pinfo->srcip),
            AF_INET6, pkt, 0, loc, pinfo, &pinfo->tv);
    matched += lookup_static_ranges((struct sockaddr *)(&pinfo->destip),
            AF_INET6, pkt, 1, loc, pinfo, &pinfo->tv);

    return matched;
}


int ipv4_comm_contents(libtrace_packet_t *pkt, packet_info_t *pinfo,
        libtrace_ip_t *ip UNUSED, uint32_t rem, colthread_local_t *loc) {

    struct sockaddr_in *cmp;
    openli_export_recv_t *msg;
    int matched = 0;
    ipv4_target_t *tgt;
    ipsession_t *sess, *tmp;
    openli_cc_prefix_filter_t *cc_exclude = NULL;

    if (rem < sizeof(libtrace_ip_t)) {
        /* Truncated IP header */
        logger(LOG_INFO, "OpenLI: Got IPv4 packet with truncated header?");
        return 0;
    }

    /* Check if ipsrc or ipdst match any of our active intercepts.
     * NOTE: a packet can match multiple intercepts so don't break early.
     */

    cmp = (struct sockaddr_in *)(&pinfo->srcip);
    HASH_FIND(hh, loc->activeipv4intercepts, &(cmp->sin_addr.s_addr),
            sizeof(cmp->sin_addr.s_addr), tgt);

    if (tgt) {
        HASH_ITER(hh, tgt->intercepts, sess, tmp) {

            if (sess->common.tomediate == OPENLI_INTERCEPT_OUTPUTS_IRIONLY) {
                continue;
            }
            if (pinfo->tv.tv_sec < sess->common.tostart_time) {
                continue;
            }

            if (sess->common.toend_time > 0 && pinfo->tv.tv_sec >=
                    sess->common.toend_time) {
                continue;
            }

            if (sess->common.liid) {
                cc_exclude = lookup_cc_prefix_filter(loc,
                        sess->common.liid_key);
                if (suppress_cc(cc_exclude, AF_INET, pinfo)) {
                    continue;
                }
            }

            matched ++;
            if (sess->common.targetagency == NULL ||
                    strcmp(sess->common.targetagency, "pcapdisk") == 0) {
                msg = create_rawip_cc_job(sess->common.liid_key,
                        sess->common.destid, pkt);
            } else if (sess->accesstype == INTERNET_ACCESS_TYPE_MOBILE) {
                msg = create_epscc_job_from_ip(sess->cin,
                        sess->common.liid, sess->common.destid, pkt, 0,
                        sess->common.authcc, sess->common.delivcc);
            } else {
                msg = create_ipcc_job(sess->cin, sess->common.liid,
                        sess->common.destid, pkt, 0, sess->common.authcc,
                        sess->common.delivcc);
            }
            if (msg != NULL) {
                publish_openli_msg_buffered(loc,
                        sess->common.seqtrackerid, msg);
            }
        }
    }

    cmp = (struct sockaddr_in *)(&pinfo->destip);
    HASH_FIND(hh, loc->activeipv4intercepts, &(cmp->sin_addr.s_addr),
            sizeof(cmp->sin_addr.s_addr), tgt);

    if (tgt) {
        HASH_ITER(hh, tgt->intercepts, sess, tmp) {
            if (sess->common.tomediate == OPENLI_INTERCEPT_OUTPUTS_IRIONLY) {
                continue;
            }
            if (pinfo->tv.tv_sec < sess->common.tostart_time) {
                continue;
            }

            if (sess->common.toend_time > 0 && pinfo->tv.tv_sec >=
                    sess->common.toend_time) {
                continue;
            }

            if (sess->common.liid) {
                cc_exclude = lookup_cc_prefix_filter(loc, sess->common.liid_key);
                if (suppress_cc(cc_exclude, AF_INET, pinfo)) {
                    continue;
                }
            }

            matched ++;
            if (sess->common.targetagency == NULL ||
                    strcmp(sess->common.targetagency, "pcapdisk") == 0) {
                msg = create_rawip_cc_job(sess->common.liid_key,
                        sess->common.destid, pkt);
            } else if (sess->accesstype == INTERNET_ACCESS_TYPE_MOBILE) {
                msg = create_epscc_job_from_ip(sess->cin,
                        sess->common.liid, sess->common.destid, pkt, 1,
                        sess->common.authcc, sess->common.delivcc);
            } else {
                msg = create_ipcc_job(sess->cin, sess->common.liid,
                        sess->common.destid, pkt, 1, sess->common.authcc,
                        sess->common.delivcc);
            }
            if (msg != NULL) {
                publish_openli_msg_buffered(loc,
                        sess->common.seqtrackerid, msg);
            }
        }
    }

    if (loc->dynamicv4ranges->head != NULL) {
        matched += lookup_dynamic_v4_subnets((struct sockaddr *)(&pinfo->srcip),
                pkt, 0, loc, pinfo, &pinfo->tv);
        matched += lookup_dynamic_v4_subnets(
                (struct sockaddr *)(&pinfo->destip), pkt, 1, loc, pinfo,
                &pinfo->tv);
    }

    if (loc->activestaticintercepts == NULL) {
        goto ipv4ccdone;
    }

    matched += lookup_static_ranges((struct sockaddr *)(&pinfo->srcip),
            AF_INET, pkt, 0, loc, pinfo, &pinfo->tv);
    matched += lookup_static_ranges((struct sockaddr *)(&pinfo->destip),
            AF_INET, pkt, 1, loc, pinfo, &pinfo->tv);


ipv4ccdone:
    return matched;

}

openli_export_recv_t *create_ipcc_job_from_ipcontent(uint8_t *ipcontent,
        uint16_t iplen, char *liid, uint32_t cin, uint8_t dir,
        uint32_t destid, char *authcc, char *delivcc) {

    size_t liidlen = strlen(liid);
    openli_export_recv_t *msg = NULL;
    struct timeval tv;

    msg = calloc(1, sizeof(openli_export_recv_t));
    if (msg == NULL) {
        return msg;
    }

    gettimeofday(&tv, NULL);
    msg->type = OPENLI_EXPORT_IPCC;
    msg->destid = destid;
    msg->ts = tv;

    msg->data.ipcc.liid = strdup(liid);
    msg->data.ipcc.authcc = strdup(authcc);
    msg->data.ipcc.delivcc = strdup(delivcc);
    msg->data.ipcc.liidalloc = liidlen + 1;
    msg->data.ipcc.cin = cin;
    msg->data.ipcc.dir = dir;
    msg->data.ipcc.ipcontent = malloc(iplen);
    msg->data.ipcc.ipclen = iplen;

    memcpy(msg->data.ipcc.ipcontent, ipcontent, iplen);
    return msg;
}

void find_ipaddrs_from_l3(uint8_t *l3, uint32_t bodylen, uint8_t **srcaddr,
        uint8_t **dstaddr, uint8_t *ipversion) {

    uint8_t ihl;

    *srcaddr = *dstaddr = NULL;
    *ipversion = 0;

    if (l3 == NULL || bodylen == 0) {
        return;
    }

    *ipversion = l3[0] >> 4;
    if (*ipversion == 4) {
        ihl = (l3[0] & 0x0F) * 4;
        if (bodylen >= 20) {
            if (ihl >= 20 && bodylen >= ihl) {
                *srcaddr = l3 + 12;
                *dstaddr = l3 + 16;
            }
        }
    } else if (*ipversion == 6) {
        if (bodylen >= 40) {
            *srcaddr = l3 + 8;
            *dstaddr = l3 + 24;
        }
    }


}

uint8_t match_ipaddr_to_liid(colthread_local_t *loc,
        const char *liid, uint8_t ipversion, const void *addr,
        uint32_t *sessid, intercept_common_t *common) {

    uint8_t ret = 0;
    prefix_t pfx;
    patricia_node_t *pnode;
    ipsession_t *sess, *stmp;
    liid_set_t **all, *sliid;
    ipv4_target_t *tgt;

    if (addr == NULL || liid == NULL) {
        return 255;
    }
    if (common == NULL || common->liid_key == NULL) {
        return 255;
    }

    memset(&pfx, 0, sizeof(pfx));

    if (ipversion == 4) {
        if (!loc->activeipv4intercepts && !loc->activestaticintercepts &&
                !loc->activedynamicsubnets) {
            return ret;
        }

        if (loc->activeipv4intercepts != NULL) {
            HASH_FIND(hh, loc->activeipv4intercepts, addr, sizeof(uint32_t),
                    tgt);
            if (tgt) {
                HASH_ITER(hh, tgt->intercepts, sess, stmp) {
                    if (!sess->common.liid) {
                        continue;
                    }
                    if (strcmp(sess->common.liid, liid) == 0) {
                        *sessid = sess->cin;
                        return 1;
                    }
                }
            }
        }

        memcpy(&(pfx.add.sin), addr, 4);
        pfx.bitlen = 32;
        pfx.family = AF_INET;
        pfx.ref_count = 0;

        if (loc->activedynamicsubnets != NULL) {
            pnode = patricia_search_best2(loc->dynamicv4ranges, &pfx, 1);
            while (pnode) {
                all = (liid_set_t **)(&(pnode->data));
                HASH_FIND(hh, *all, common->liid_key, common->liid_key_len,
                        sliid);
                if (sliid) {
                    *sessid = sliid->cin;
                    return 1;
                }
                pnode = pnode->parent;
            }
        }

        if (loc->activestaticintercepts) {
            pnode = patricia_search_best2(loc->staticv4ranges, &pfx, 1);
            while (pnode) {
                all = (liid_set_t **)(&(pnode->data));
                HASH_FIND(hh, *all, common->liid_key, common->liid_key_len,
                        sliid);
                if (sliid) {
                    *sessid = sliid->cin;
                    return 1;
                }
                pnode = pnode->parent;
            }
        }


    } else if (ipversion == 6) {
        if (!loc->activeipv6intercepts && !loc->activestaticintercepts) {
            return ret;
        }

        memcpy(&(pfx.add.sin6), addr, 16);
        pfx.bitlen = 128;
        pfx.family = AF_INET6;
        pfx.ref_count = 0;

        if (loc->activeipv6intercepts != NULL) {
            pnode = patricia_search_best2(loc->dynamicv6ranges, &pfx, 1);
            while (pnode) {
                all = (liid_set_t **)(&(pnode->data));
                HASH_FIND(hh, *all, common->liid_key, common->liid_key_len,
                        sliid);
                if (sliid) {
                    *sessid = sliid->cin;
                    return 1;
                }
                pnode = pnode->parent;
            }
        }

        if (loc->activestaticintercepts != NULL) {

            pnode = patricia_search_best2(loc->staticv6ranges, &pfx, 1);
            while (pnode) {
                all = (liid_set_t **)(&(pnode->data));
                HASH_FIND(hh, *all, common->liid_key, common->liid_key_len,
                        sliid);
                if (sliid) {
                    *sessid = sliid->cin;
                    return 1;
                }
                pnode = pnode->parent;
            }
        }

    } else {
        return 255;
    }

    return ret;
}

// vim: set sw=4 tabstop=4 softtabstop=4 expandtab :
