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

#define _GNU_SOURCE

#include <string.h>
#include <json-c/json.h>
#include <assert.h>
#include <errno.h>

#include "provisioner.h"
#include "updateserver.h"
#include "logger.h"
#include "util.h"
#include "intercept_timers.h"
#include "configparser_common.h"

static const char *collector_restricted_keys[] = {
    "etsitls",
    "forwardingthreads",
    "encoderthreads",
    "seqtrackerthreads",
    "sipthreads",
    "emailthreads",
    "gtpthreads",
    "sctpthreads",
    "confirm_restart",
    "inputs",
    "provisioneraddr",
    "provisionerport",
    NULL
};

static const char *collector_restart_required_keys[] = {
    "forwardingthreads",
    "encoderthreads",
    "seqtrackerthreads",
    "sipthreads",
    "emailthreads",
    "gtpthreads",
    "sctpthreads",
    "inputs",
    NULL
};

static const char *mediator_restricted_keys[] = {
    "etsitls",
    "provisioneraddr",
    "provisionerport",
    "listenaddr",
    "listenport",
    NULL
};

struct json_agency {
    struct json_object *hi3addr;
    struct json_object *hi3port;
    struct json_object *hi2addr;
    struct json_object *hi2port;
    struct json_object *ka_freq;
    struct json_object *ka_wait;
    struct json_object *ho_retry;
    struct json_object *resend_win;
    struct json_object *agencycc;
    struct json_object *operatorid;
    struct json_object *shortoperatorid;
    struct json_object *integrity;
    struct json_object *encryptmethod;
    struct json_object *encryptkey;
    struct json_object *timefmt;
};

struct json_intercept {
    struct json_object *liid;
    struct json_object *authcc;
    struct json_object *delivcc;
    struct json_object *agencyid;
    struct json_object *mediator;
    struct json_object *accesstype;
    struct json_object *user;
    struct json_object *radiusident;
    struct json_object *mobileident;
    struct json_object *vendmirrorid;
    struct json_object *starttime;
    struct json_object *endtime;
    struct json_object *staticips;
    struct json_object *siptargets;
    struct json_object *emailtargets;
    struct json_object *tomediate;
    struct json_object *encryption;
    struct json_object *encryptkey;
    struct json_object *delivercompressed;
    struct json_object *xids;
    struct json_object *xid;
    struct json_object *udpsinks;
    struct json_object *cc_exclude_groups;
};

struct json_prov_options {
    struct json_object *defaultemailcompress;
    struct json_object *rmqenabled;
};

struct json_component_options {
    struct json_object *name;
    struct json_object *config;
};

#define EXTRACT_JSON_INT_PARAM(name, uptype, jsonobj, dest, errflag, \
        minval, maxval, force) \
    if ((*errflag) == 0) { \
        int64_t ival = 0; \
        errno = 0; \
        if (jsonobj != NULL) { \
            ival = json_object_get_int64(jsonobj); \
        } \
        if (errno != 0 || jsonobj == NULL) { \
            if (force) { \
                logger(LOG_INFO, "error, could not parse '%s' in %s update socket message", name, uptype); \
                snprintf(cinfo->answerstring, 4096, "%s <p>OpenLI provisioner could not parse '%s' in %s update socket message. %s", update_failure_page_start, name, uptype, update_failure_page_end); \
                *errflag = 1; \
            } \
        } else if (ival < minval) { \
            dest = minval; \
        } else if (ival > maxval) { \
            dest = maxval; \
        } else { \
            dest = ival; \
        } \
    }


#define EXTRACT_JSON_STRING_PARAM(name, uptype, jsonobj, dest, errflag, force) \
    if ((*errflag) == 0) { \
        const char *objstr = NULL; \
        if (jsonobj != NULL) { \
            objstr = json_object_get_string(jsonobj); \
        } \
        if (objstr == NULL || jsonobj == NULL) { \
            if (force) { \
                logger(LOG_INFO, "error, could not parse '%s' in %s update socket message", name, uptype); \
                snprintf(cinfo->answerstring, 4096, "%s <p>OpenLI provisioner could not parse '%s' in %s update socket message. %s", update_failure_page_start, name, uptype, update_failure_page_end); \
                *errflag = 1; \
            } \
        } else if (objstr != NULL && !is_valid_utf8(objstr)) { \
            logger(LOG_INFO, "error, could not parse '%s' in %s update socket message as it was not a UTF-8 compliant value", name, uptype); \
            snprintf(cinfo->answerstring, 4096, "%s <p>OpenLI provisioner could not parse '%s' in %s update socket message (must be a UTF-8 string). %s", update_failure_page_start, name, uptype, update_failure_page_end); \
            *errflag = 1; \
        } else { \
            dest = strdup(objstr); \
        } \
    }

#define MODIFY_STRING_MEMBER(newmem, oldmem, changeflag) \
    if ((newmem) != NULL) { \
        if (newmem[0] == '\0') { \
            if (oldmem != NULL) { \
                free(oldmem); oldmem = NULL; *changeflag = 1; \
            } \
            free(newmem); \
            newmem = NULL; \
        } else if (oldmem == NULL) { \
            oldmem = newmem; newmem = NULL; *changeflag = 1; \
        } else if (strcmp(oldmem, newmem) != 0) { \
            free(oldmem); oldmem = newmem; *changeflag = 1; newmem = NULL; \
        } else { \
            free(newmem); newmem = NULL; \
        } \
    }

#define INIT_JSON_INTERCEPT_PARSING \
    tknr = json_tokener_new(); \
    \
    parsed = json_tokener_parse_ex(tknr, cinfo->jsonbuffer, cinfo->jsonlen); \
    if (parsed == NULL) { \
        logger(LOG_INFO, \
                "OpenLI: unable to parse JSON received over update socket: %s", \
                json_tokener_error_desc(json_tokener_get_error(tknr))); \
        snprintf(cinfo->answerstring, 4096, \
                "%s <p>OpenLI provisioner was unable to parse JSON received over update socket: %s. %s", \
                update_failure_page_start, \
                json_tokener_error_desc(json_tokener_get_error(tknr)), \
                update_failure_page_end); \
        goto cepterr; \
    } \

#define INIT_JSON_AGENCY_PARSING \
    memset(&agjson, 0, sizeof(struct json_agency)); \
    tknr = json_tokener_new(); \
    \
    parsed = json_tokener_parse_ex(tknr, cinfo->jsonbuffer, cinfo->jsonlen); \
    if (parsed == NULL) { \
        logger(LOG_INFO, \
                "OpenLI: unable to parse JSON received over update socket: %s", \
                json_tokener_error_desc(json_tokener_get_error(tknr))); \
        snprintf(cinfo->answerstring, 4096, \
                "%s <p>OpenLI provisioner was unable to parse JSON received over update socket: %s. %s", \
                update_failure_page_start, \
                json_tokener_error_desc(json_tokener_get_error(tknr)), \
                update_failure_page_end); \
        goto agencyerr; \
    } \
    \
    if (!(json_object_object_get_ex(parsed, "agencyid", &agencyid))) { \
        logger(LOG_INFO, "OpenLI: error, agency update socket messages must include an 'agencyid'!"); \
        snprintf(cinfo->answerstring, 4096, \
                "%s <p>Agency update socket messages must include an 'agencyid'! %s", \
                update_failure_page_start, update_failure_page_end); \
        goto agencyerr; \
    } \
    \
    idstr = json_object_get_string(agencyid); \
    if (idstr == NULL) { \
        logger(LOG_INFO, "OpenLI: error, could not parse 'agencyid' in agency update socket message"); \
        snprintf(cinfo->answerstring, 4096, \
                "%s <p>'agencyid' field in agency update was unparseable. %s", \
                update_failure_page_start, update_failure_page_end); \
        goto agencyerr; \
    }

static inline uint8_t is_valid_utf8(const char *s) {
    const unsigned char *p = (const unsigned char *)s;

    if (!p) {
        return 0;
    }

    while (*p != '\0') {
        if (p[0] <= 0x7F) {
            p++;
        } else if (p[0] >= 0xC2 && p[0] <= 0xDF) {
            if ((p[1] & 0xC0) != 0x80) {
                return 0;
            }
            p += 2;
        } else if (p[0] == 0xE0) {
            if (p[1] < 0xA0 || p[1] > 0xBF || (p[2] & 0xC0) != 0x80) {
                return 0;
            }
            p += 3;
        } else if ((p[0] >= 0xE1 && p[0] <= 0xEC) ||
                p[0] ==0xEE || p[0] == 0xEF) {
            if ((p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80) {
                return 0;
            }
            p += 3;
        } else if (p[0] == 0xED) {
            if (p[1] < 0x80 || p[1] > 0x9F || (p[2] & 0xC0) != 0x80) {
                return 0;
            }
            p += 3;
        } else if (p[0] == 0xF0) {
            if (p[1] < 0x90 || p[1] > 0xBF ||
                    (p[2] & 0xc0) != 0x80 || (p[3] & 0xC0) != 0x80) {
                return 0;
            }
            p += 4;
        } else if (p[0] >= 0xF1 && p[0] <= 0xF3) {
            if ((p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80 ||
                    (p[3] & 0xC0) != 0x80) {
                return 0;
            }
            p += 4;
        } else if (p[0] == 0xF4) {
            if (p[1] < 0x80 || p[1] > 0x8F || (p[2] & 0xC0) != 0x80 ||
                    (p[3] & 0xC0) != 0x80) {
                return 0;
            }
            p += 4;
        } else {
            return 0;
        }
    }

    return 1;
}


static inline uint8_t parse_vendormirror_type(const char *str) {
    if (!str) {
        return OPENLI_CORE_SERVER_UNKNOWN;
    }

    if (strcasecmp(str, "alu") == 0 || strcasecmp(str, "alumirror") == 0 ||
            strcasecmp(str, "alu-mirror") == 0) {
        return OPENLI_CORE_SERVER_ALUMIRROR;
    }

    if (strcasecmp(str, "cisco") == 0 || strcasecmp(str, "ciscomirror") == 0 ||
            strcasecmp(str, "cisco-mirror") == 0) {
        return OPENLI_CORE_SERVER_CISCOMIRROR;
    }

    if (strcasecmp(str, "juniper") == 0 || strcasecmp(str, "jmirror") == 0) {
        return OPENLI_CORE_SERVER_JMIRROR;
    }
    return OPENLI_CORE_SERVER_UNKNOWN;
}

static inline void extract_agency_json_objects(struct json_agency *agjson,
        struct json_object *parsed) {

    json_object_object_get_ex(parsed, "hi3address", &(agjson->hi3addr));
    json_object_object_get_ex(parsed, "hi2address", &(agjson->hi2addr));
    json_object_object_get_ex(parsed, "hi3port", &(agjson->hi3port));
    json_object_object_get_ex(parsed, "hi2port", &(agjson->hi2port));
    json_object_object_get_ex(parsed, "keepalivefreq", &(agjson->ka_freq));
    json_object_object_get_ex(parsed, "keepalivewait", &(agjson->ka_wait));
    json_object_object_get_ex(parsed, "connectretrywait", &(agjson->ho_retry));
    json_object_object_get_ex(parsed, "resendwindow", &(agjson->resend_win));
    json_object_object_get_ex(parsed, "timestampformat", &(agjson->timefmt));
    json_object_object_get_ex(parsed, "agencycc", &(agjson->agencycc));
    json_object_object_get_ex(parsed, "operatorid", &(agjson->operatorid));
    json_object_object_get_ex(parsed, "altoperatorid",
            &(agjson->shortoperatorid));
    json_object_object_get_ex(parsed, "integrity", &(agjson->integrity));
    json_object_object_get_ex(parsed, "payloadencryption",
            &(agjson->encryptmethod));
    json_object_object_get_ex(parsed, "encryptionkey", &(agjson->encryptkey));

}

static inline void extract_component_options_json_objects(
        struct json_component_options *opts, struct json_object *parsed) {

    json_object_object_get_ex(parsed, "name", &(opts->name));
    json_object_object_get_ex(parsed, "configuration", &(opts->config));
}

static inline void extract_provisioner_options_json_objects(
        struct json_prov_options *opts, struct json_object *parsed) {

    json_object_object_get_ex(parsed, "email-defaultdelivercompressed",
            &(opts->defaultemailcompress));
    json_object_object_get_ex(parsed, "RMQenabled", &(opts->rmqenabled));
}

static inline void extract_intercept_json_objects(
        struct json_intercept *ipjson, struct json_object *parsed) {

    memset(ipjson, 0, sizeof(struct json_intercept));

    json_object_object_get_ex(parsed, "liid", &(ipjson->liid));
    json_object_object_get_ex(parsed, "authcc", &(ipjson->authcc));
    json_object_object_get_ex(parsed, "delivcc", &(ipjson->delivcc));
    json_object_object_get_ex(parsed, "agencyid", &(ipjson->agencyid));
    json_object_object_get_ex(parsed, "mediator", &(ipjson->mediator));
    json_object_object_get_ex(parsed, "user", &(ipjson->user));
    json_object_object_get_ex(parsed, "accesstype", &(ipjson->accesstype));
    json_object_object_get_ex(parsed, "radiusident", &(ipjson->radiusident));
    json_object_object_get_ex(parsed, "mobileident", &(ipjson->mobileident));
    json_object_object_get_ex(parsed, "starttime", &(ipjson->starttime));
    json_object_object_get_ex(parsed, "endtime", &(ipjson->endtime));
    json_object_object_get_ex(parsed, "outputhandovers", &(ipjson->tomediate));
    json_object_object_get_ex(parsed, "payloadencryption", &(ipjson->encryption));
    json_object_object_get_ex(parsed, "encryptionkey", &(ipjson->encryptkey));
    json_object_object_get_ex(parsed, "vendmirrorid", &(ipjson->vendmirrorid));
    json_object_object_get_ex(parsed, "staticips", &(ipjson->staticips));
    json_object_object_get_ex(parsed, "udpsinks", &(ipjson->udpsinks));
    json_object_object_get_ex(parsed, "cc_exclude_groups",
            &(ipjson->cc_exclude_groups));
    json_object_object_get_ex(parsed, "siptargets", &(ipjson->siptargets));
    json_object_object_get_ex(parsed, "targets", &(ipjson->emailtargets));
    json_object_object_get_ex(parsed, "delivercompressed", &(ipjson->delivercompressed));
    json_object_object_get_ex(parsed, "xids", &(ipjson->xids));
    json_object_object_get_ex(parsed, "xid", &(ipjson->xid));
}

static char *merge_json_objects(const char *existing, const char *received) {

    struct json_tokener *tknr = json_tokener_new();
    struct json_object *old = NULL, *newobj = NULL;
    char *result = NULL;

    if (existing) {
        old = json_tokener_parse_ex(tknr, existing, strlen(existing));
        json_tokener_reset(tknr);
    }

    if (received) {
        newobj = json_tokener_parse_ex(tknr, received, strlen(received));
        json_tokener_reset(tknr);
    }

    if (!old) {
        if (newobj) {
            result = strdup(json_object_to_json_string(newobj));
        }
    } else if (!newobj) {
        result = strdup(json_object_to_json_string(old));
    } else if (json_object_get_type(old) == json_type_object &&
            json_object_get_type(newobj) == json_type_object) {
        json_object_object_foreach(newobj, key, val) {
            json_object_get(val);
            json_object_object_add(old, key, val);
        }
        result = strdup(json_object_to_json_string(old));
    } else {
        // hope we never get here...
        result = strdup(json_object_to_json_string(newobj));
    }

    if (old) {
        json_object_put(old);
    }
    if (newobj) {
        json_object_put(newobj);
    }

    json_tokener_free(tknr);
    return result;
}

static inline int compare_ipcc_prefix_filter_cidrs(ipcc_prefix_filter_t *a,
        ipcc_prefix_filter_t *b) {

    size_t i, j;
    uint8_t found = 0;

    if (a->pfx_count != b->pfx_count) {
        return 1;
    }

    for (i = 0; i < a->pfx_count; i++) {
        found = 0;
        for (j = 0; j < b->pfx_count; j++) {
            if (strcmp(a->pfx_cidrs[i], b->pfx_cidrs[j]) == 0) {
                found = 1;
                break;
            }
        }
        if (!found) return 1;
    }
    return 0;

}

static inline int compare_intercept_times(intercept_common_t *latest,
        intercept_common_t *current) {

    int changed = 0;

    if (latest->tostart_time == -1 && latest->toend_time == -1) {

        /* No new times were provided in the JSON object */
        return 0;
    }

    if (latest->tostart_time != -1) {
        if (latest->tostart_time != current->tostart_time) {
            current->tostart_time = latest->tostart_time;
            changed = 1;
        }
    }

    if (latest->toend_time != -1) {
        if (latest->toend_time != current->toend_time) {
            current->toend_time = latest->toend_time;
            changed = 1;
        }
    }

    return changed;
}

static inline void new_intercept_liidmapping(provision_state_t *state,
        intercept_common_t *common) {

    int liidmapped = 0;
    prov_agency_t *lea = NULL;

    if (common->targetagency == NULL) {
        return;
    }

    if (strcmp(common->targetagency, "pcapdisk") != 0) {
        HASH_FIND_STR(state->interceptconf.leas, common->targetagency, lea);
        if (lea) {
            liidmapped = 1;
        }
    } else {
        liidmapped = 1;
    }

    if (liidmapped) {
        liid_hash_t *h = add_liid_mapping(&(state->interceptconf), common);
        if (announce_liidmapping_to_mediators(state, h) < 0) {
            logger(LOG_INFO,
                    "OpenLI provisioner: unable to announce new IP intercept %s to mediators.",
                    common->liid);
        }
    }
}

static int parse_intercept_xids(intercept_common_t *common,
        struct json_object *xids, update_con_info_t *cinfo) {

    struct json_object *xidobj;
    size_t i;
    int parseerr = 0;
    uuid_t parsed;

    if (json_object_get_type(xids) != json_type_array) {
        logger(LOG_INFO, "OpenLI update socket: 'xids' must be expressed as a JSON array");
        goto xiderr;
    }

    for (i = 0; i < (size_t)json_object_array_length(xids); i++) {
        char *uuidstring = NULL;
        xidobj = json_object_array_get_idx(xids, i);
        EXTRACT_JSON_STRING_PARAM("xid", "xids", xidobj, uuidstring,
                &parseerr, false);
        if (parseerr) {
            if (uuidstring) {
                free(uuidstring);
            }
            goto xiderr;
        }

        if (uuidstring) {
            if (uuid_parse(uuidstring, parsed) < 0) {
                free(uuidstring);
                snprintf(cinfo->answerstring, 4096,
                        "'xid' parameters must be valid RFC 4122 UUID strings");
                goto xiderr;
            }

            common->xid_count ++;
            common->xids = realloc(common->xids,
                    sizeof(uuid_t) * common->xid_count);
            uuid_copy(common->xids[common->xid_count - 1], parsed);
            free(uuidstring);
        }
    }

    if (common->xid_count > MAX_PERINTERCEPT_XIDS) {
        logger(LOG_INFO, "OpenLI update socket: no more than %d 'xids' are supported for a single intercept", MAX_PERINTERCEPT_XIDS);
        goto xiderr;
    }

    return 0;

xiderr:
    return -1;
}

static int check_jsonconfig_keys_restart_required(json_object *config_obj,
        const char **restartkeys, const char **failkey) {

    int i;

    for (i = 0; restartkeys[i] != NULL; i++) {
        if (json_object_object_get_ex(config_obj, restartkeys[i], NULL)) {
            // modifying this config option will require a restart of the
            // affected component, so we're going to need explicit
            // confirmation from the requesting party
            if (failkey) {
                *failkey = restartkeys[i];
            }
            return 1;
        }
    }
    return 0;
}

static int check_jsonconfig_keys_authorized(json_object *config_obj,
        const char **restrictedkeys, uint32_t authcaps,
        const char **failkey) {
    int i;

    /* If we have orchestration capabilty, we can do anything */
    if (authcaps & OPENLI_PROV_CAP_ORCHESTRATION) {
        return 1;
    }

    for (i = 0; restrictedkeys[i] != NULL; i++) {
        if (json_object_object_get_ex(config_obj, restrictedkeys[i], NULL)) {
            // there's a restricted key in our request payload and we don't
            // have permission to modify this -- DENY
            if (failkey) {
                *failkey = restrictedkeys[i];
            }
            return 0;
        }
    }
    return 1;
}

static int check_confirm_restart_flag(struct json_object *parsed,
        struct json_object *cfgobj) {

    struct json_object *confirmobj = NULL;

    if (cfgobj && json_object_object_get_ex(cfgobj, "confirm_restart",
            &confirmobj)) {
        if (json_object_is_type(confirmobj, json_type_boolean)) {
            return json_object_get_boolean(confirmobj);
        }
    }
    if (parsed && json_object_object_get_ex(parsed, "confirm_restart",
            &confirmobj)) {
        if (json_object_is_type(confirmobj, json_type_boolean)) {
            return json_object_get_boolean(confirmobj);
        }
    }

    return 0;
}

static int parse_intercept_common_json(struct json_intercept *jsonp,
        intercept_common_t *common, const char *cepttype,
        update_con_info_t *cinfo, bool is_new, int epoll_fd) {

    int parseerr = 0;
    char *encryptmethodstring = NULL;
    char *encstr = NULL;  /* JSON-sourced encryption key string */
    char *liidstr = NULL;
    char *uuidstring = NULL;
    struct timeval tv;
    prov_intercept_data_t *timers = NULL;

	/* init binary key state */
	memset(common->encryptkey, 0, OPENLI_MAX_ENCRYPTKEY_LEN);
	common->encryptkey_len = 0;

	if (is_new) {
        common->tostart_time = 0;
        common->toend_time = 0;
        common->encrypt = OPENLI_PAYLOAD_ENCRYPTION_NOT_SPECIFIED;
        timers = calloc(1, sizeof(prov_intercept_data_t));
        timers->start_timer = NULL;
        timers->end_timer = NULL;
        timers->start_hi1_sent = 0;
        timers->end_hi1_sent = 0;
        common->local = timers;
        common->xids = NULL;
        common->xid_count = 0;
    } else {
        common->tostart_time = (uint64_t)-1;
        common->toend_time = (uint64_t)-1;
        common->encrypt = OPENLI_PAYLOAD_ENCRYPTION_NOT_SPECIFIED;
        common->local = NULL;
        common->xids = NULL;
        common->xid_count = 0;
        common->tomediate = OPENLI_INTERCEPT_OUTPUTS_UNSPECIFIED;
    }

    if (common->liid == NULL) {
        EXTRACT_JSON_STRING_PARAM("liid", cepttype, jsonp->liid,
                liidstr, &parseerr, true);
    }

    EXTRACT_JSON_STRING_PARAM("authcc", cepttype, jsonp->authcc,
            common->authcc, &parseerr, is_new);
    EXTRACT_JSON_STRING_PARAM("delivcc", cepttype, jsonp->delivcc,
            common->delivcc, &parseerr, is_new);
    EXTRACT_JSON_STRING_PARAM("agencyid", cepttype, jsonp->agencyid,
            common->targetagency, &parseerr, is_new);
    EXTRACT_JSON_INT_PARAM("outputhandovers", cepttype,
            jsonp->tomediate, common->tomediate, &parseerr, 0, 3, false);
    EXTRACT_JSON_INT_PARAM("mediator", cepttype, jsonp->mediator,
            common->destid, &parseerr, 1, 1000000, is_new);
    EXTRACT_JSON_INT_PARAM("starttime", cepttype, jsonp->starttime,
            common->tostart_time, &parseerr, 0, 0xFFFFFFFF, false);
    EXTRACT_JSON_INT_PARAM("endtime", cepttype, jsonp->endtime,
            common->toend_time, &parseerr, 0, 0xFFFFFFFF, false);
    EXTRACT_JSON_STRING_PARAM("payloadencryption", cepttype,
            jsonp->encryption, encryptmethodstring, &parseerr, false);
    /* extract textual key into temporary string; we will decode to bytes below */
    EXTRACT_JSON_STRING_PARAM("encryptionkey", cepttype,
            jsonp->encryptkey, encstr, &parseerr, false);

    EXTRACT_JSON_STRING_PARAM("xid", cepttype, jsonp->xid, uuidstring,
            &parseerr, false);

    if (encryptmethodstring) {
        common->encrypt = map_encrypt_method_string(encryptmethodstring);
        free(encryptmethodstring);
    }

    /* If client supplied an encryption key string, normalize it to 24 bytes */
    if (encstr && common->encrypt > OPENLI_PAYLOAD_ENCRYPTION_NONE) {
        if (openli_parse_encryption_key_string(encstr, common->encryptkey,
                &(common->encryptkey_len), cinfo->answerstring, 4096) < 0) {
            free(encstr);
            if (liidstr) {
                free(liidstr);
            }
            return -1;
        }
        free(encstr);
        encstr = NULL;
    }

    if (liidstr) {
        if (openli_parse_liid_string(liidstr, &(common->liid),
                &(common->liid_format), cinfo->answerstring, 4096) < 0) {
            free(liidstr);
            return -1;
        }
        free(liidstr);
        liidstr = NULL;
    }

    if (uuidstring) {
        uuid_t parsed;
        if (uuid_parse(uuidstring, parsed) < 0) {
            free(uuidstring);
            snprintf(cinfo->answerstring, 4096,
                    "'xid' parameter must be a valid RFC 4122 UUID string");
            return -1;
        }

        common->xids = calloc(1, sizeof(uuid_t));
        common->xid_count = 1;
        uuid_copy(common->xids[0], parsed);
        free(uuidstring);
    }

    if (jsonp->xids) {
        if (parse_intercept_xids(common, jsonp->xids, cinfo) < 0) {
            return -1;
        }
    }

    if (common->authcc) {
        common->authcc_len = strlen(common->authcc);
        if (common->authcc_len != 2) {
            snprintf(cinfo->answerstring, 4096,
                    "'authcc' parameter must be exactly 2 letters");
            return -1;
        }
    }
    if (common->delivcc) {
        common->delivcc_len = strlen(common->delivcc);
        if (common->delivcc_len != 2) {
            snprintf(cinfo->answerstring, 4096,
                    "'delivcc' parameter must be exactly 2 letters");
            return -1;
        }
    }
    if (common->liid) {
        common->liid_len = strlen(common->liid);
    }

    if (common->liid && common->authcc) {
        if (set_intercept_liid_key(common, cinfo->answerstring, 4096) < 0) {
            return -1;
        }
    }

	if (is_new) {
		if (common->encrypt != OPENLI_PAYLOAD_ENCRYPTION_NONE &&
                common->encrypt != OPENLI_PAYLOAD_ENCRYPTION_NOT_SPECIFIED) {
			if (common->encryptkey_len != OPENLI_AES192_KEY_LEN) {
				snprintf(cinfo->answerstring, 4096,
						"'encryptionkey' parameter (0x + 48 hex or 24 ASCII) is required for AES-192");
				return -1;
			}
		}

        /* If we are new, we can just go ahead and add any timers that
         * we need for this intercept.
         */
        if (timers && (common->tostart_time > 0 || common->toend_time > 0)) {
            gettimeofday(&tv, NULL);

            if (common->tostart_time > 0 && common->toend_time > 0 &&
                    common->tostart_time >= common->toend_time) {
                snprintf(cinfo->answerstring, 4096, "'starttime' parameter must be a timestamp BEFORE the 'endtime' timestamp");
                return -1;
            }

            if (common->tostart_time > 0 && tv.tv_sec >= 0 &&
                    common->tostart_time > tv.tv_sec) {
                if (add_intercept_timer(epoll_fd, common->tostart_time,
                        tv.tv_sec, timers, PROV_EPOLL_INTERCEPT_START) < 0) {
                    snprintf(cinfo->answerstring, 4096, "unable to create a 'intercept start' timer for intercept %s", common->liid);
                    return -1;
                }

            }
            if (common->toend_time > 0 && tv.tv_sec >= 0 &&
                    common->toend_time > tv.tv_sec) {
                if (add_intercept_timer(epoll_fd, common->toend_time,
                        tv.tv_sec, timers, PROV_EPOLL_INTERCEPT_HALT) < 0) {
                    snprintf(cinfo->answerstring, 4096, "unable to create a 'intercept end' timer for intercept %s", common->liid);
                    return -1;
                }
            }
        }
    }


    if (parseerr) {
        return -1;
    }
    return 0;
}

static int update_intercept_common(intercept_common_t *parsed,
        intercept_common_t *existing, int *changed, int *agencychanged,
        int *timeschanged, provision_state_t *state, update_con_info_t *cinfo) {

    payload_encryption_method_t enc;
    prov_intercept_data_t *timers = (prov_intercept_data_t *)(existing->local);
    int encryptchanged = 0;
    int opchanged = 0;

    /* Check if encryption options are valid -- if not, roll back without
     * changing anything.
     */
    if (parsed->encrypt == OPENLI_PAYLOAD_ENCRYPTION_NOT_SPECIFIED) {
        enc = existing->encrypt;
    } else {
        enc = parsed->encrypt;
    }

    if (enc > OPENLI_PAYLOAD_ENCRYPTION_NONE) {
        /* For modify: accept either an existing valid key, or a new valid key */
        if (parsed->encryptkey_len != OPENLI_AES192_KEY_LEN &&
                existing->encryptkey_len != OPENLI_AES192_KEY_LEN) {
            snprintf(cinfo->answerstring, 4096,
                    "'encryptionkey' (0x + 48 hex or 24 ASCII) is required for AES-192");
            return -1;
        }
    }

    if (parsed->authcc && strcmp(parsed->authcc, existing->authcc) != 0) {
        snprintf(cinfo->answerstring, 4096,
                "the 'authcc' of an existing intercept cannot be modified -- withdraw intercept %s and create a new one instead",
                existing->liid);
        return -1;
    }

    if (compare_xid_list(parsed, existing) != 0) {
        *changed = 1;
        free(existing->xids);
        existing->xids = parsed->xids;
        existing->xid_count = parsed->xid_count;
        parsed->xids = NULL;
        parsed->xid_count = 0;
    }

    MODIFY_STRING_MEMBER(parsed->delivcc, existing->delivcc, changed);
    existing->delivcc_len  = strlen(existing->delivcc);

    if (parsed->tomediate != existing->tomediate &&
            parsed->tomediate != OPENLI_INTERCEPT_OUTPUTS_UNSPECIFIED) {
        existing->tomediate = parsed->tomediate;
        *changed = 1;
    }

    if (parsed->destid != existing->destid && parsed->destid != 0) {
        existing->destid = parsed->destid;
        *changed = 1;
    }

    MODIFY_STRING_MEMBER(parsed->targetagency, existing->targetagency,
            agencychanged);

    if (*agencychanged) {
        timers->start_hi1_sent = 0;
    }

    if (parsed->encrypt != existing->encrypt &&
            parsed->encrypt != OPENLI_PAYLOAD_ENCRYPTION_NOT_SPECIFIED) {
        encryptchanged = 1;
        existing->encrypt = parsed->encrypt;
    }

    /* If a new key was provided (len==24) and it differs, copy it in */
    if (parsed->encryptkey_len == OPENLI_AES192_KEY_LEN) {
        if (existing->encryptkey_len != parsed->encryptkey_len ||
                memcmp(existing->encryptkey, parsed->encryptkey,
                    parsed->encryptkey_len) != 0) {
            memcpy(existing->encryptkey, parsed->encryptkey,
                    parsed->encryptkey_len);
            if (parsed->encryptkey_len < OPENLI_MAX_ENCRYPTKEY_LEN) {
                memset(existing->encryptkey + parsed->encryptkey_len, 0,
                        OPENLI_MAX_ENCRYPTKEY_LEN - parsed->encryptkey_len);
            }
            existing->encryptkey_len = parsed->encryptkey_len;
            encryptchanged = 1;
        }
    }

    if (*agencychanged || encryptchanged) {
        new_intercept_liidmapping(state, existing);
    }
    if (encryptchanged) {
        *changed = 1;
    }
    if (opchanged) {
        *changed = 1;
    }

    if (compare_intercept_times(parsed, existing) == 1) {
        *timeschanged = 1;
    }

    return 0;
}

int remove_voip_intercept(update_con_info_t *cinfo,
        provision_state_t *state, const char *idstr, uint8_t send_deactivate) {

    voipintercept_t *found;
    char *target_info;
    int ambiguous = 0;

    FIND_INTERCEPT_BY_ID(voipintercept_t, state->interceptconf.voipintercepts,
            idstr, found, ambiguous);

    if (ambiguous) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>%d VOIP intercepts exist with the LIID %s -- specify the intercept to remove as '&lt;authcc&gt;-&lt;liid&gt;'. %s",
                update_failure_page_start, ambiguous, idstr,
                update_failure_page_end);
        cinfo->answercode = MHD_HTTP_CONFLICT;
        return 0;
    }

    if (found) {
        HASH_DELETE(hh_liid, state->interceptconf.voipintercepts, found);
        halt_existing_intercept(state, (void *)found,
                OPENLI_PROTO_HALT_VOIPINTERCEPT);
        remove_liid_mapping(state, &(found->common), 0);
        target_info = list_sip_targets(found, 256);
        if (send_deactivate) {
            announce_hi1_notification_to_mediators(state, &(found->common),
                    target_info, HI1_LI_DEACTIVATED);
        }
        free_prov_intercept_data(&(found->common), state->epoll_fd);
        if (target_info) {
            free(target_info);
        }
        logger(LOG_INFO,
                "OpenLI: removed VOIP intercept '%s' via update socket.",
                idstr);
        free_single_voipintercept(found);
        return 1;
    }
    return 0;
}

int remove_email_intercept(update_con_info_t *cinfo,
        provision_state_t *state, const char *idstr, uint8_t send_deactivate) {

    emailintercept_t *found;
    char *target_info;
    int ambiguous = 0;

    FIND_INTERCEPT_BY_ID(emailintercept_t,
            state->interceptconf.emailintercepts, idstr, found, ambiguous);

    if (ambiguous) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>%d Email intercepts exist with the LIID %s -- specify the intercept to remove as '&lt;authcc&gt;-&lt;liid&gt;'. %s",
                update_failure_page_start, ambiguous, idstr,
                update_failure_page_end);
        cinfo->answercode = MHD_HTTP_CONFLICT;
        return 0;
    }

    if (found) {
        HASH_DELETE(hh_liid, state->interceptconf.emailintercepts, found);
        halt_existing_intercept(state, (void *)found,
                OPENLI_PROTO_HALT_EMAILINTERCEPT);
        remove_liid_mapping(state, &(found->common), 0);
        target_info = list_email_targets(found, 256);
        if (send_deactivate) {
            announce_hi1_notification_to_mediators(state, &(found->common),
                    target_info, HI1_LI_DEACTIVATED);
        }
        free_prov_intercept_data(&(found->common), state->epoll_fd);
        if (target_info) {
            free(target_info);
        }
        logger(LOG_INFO,
                "OpenLI: removed Email intercept '%s' via update socket.",
                idstr);
        free_single_emailintercept(found);
        return 1;
    }
    return 0;
}

int remove_ip_intercept(update_con_info_t *cinfo,
        provision_state_t *state, const char *idstr, uint8_t send_deactivate) {

    ipintercept_t *found;
    int ambiguous = 0;

    FIND_INTERCEPT_BY_ID(ipintercept_t, state->interceptconf.ipintercepts,
            idstr, found, ambiguous);

    if (ambiguous) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>%d IP intercepts exist with the LIID %s -- specify the intercept to remove as '&lt;authcc&gt;-&lt;liid&gt;'. %s",
                update_failure_page_start, ambiguous, idstr,
                update_failure_page_end);
        cinfo->answercode = MHD_HTTP_CONFLICT;
        return 0;
    }

    if (!found) {
        return 0;
    }

    if (found->udp_sinks) {
        intercept_udp_sink_t *sink, *tmp;
        HASH_ITER(hh, found->udp_sinks, sink, tmp) {
            remove_udp_sink_mapping(state, found->common.liid, sink->key);
        }
    }
    HASH_DELETE(hh_liid, state->interceptconf.ipintercepts, found);
    halt_existing_intercept(state, (void *)found,
            OPENLI_PROTO_HALT_IPINTERCEPT);
    remove_liid_mapping(state, &(found->common), 0);
    if (send_deactivate) {
        announce_hi1_notification_to_mediators(state, &(found->common),
                found->username, HI1_LI_DEACTIVATED);
    }
    free_prov_intercept_data(&(found->common), state->epoll_fd);
    logger(LOG_INFO,
            "OpenLI: removed IP intercept '%s' via update socket.",
            idstr);
    free_single_ipintercept(found);
    return 1;
}

int remove_ipcc_filter(update_con_info_t *cinfo,
        provision_state_t *state, const char *name, uint8_t cascade) {

    ipcc_prefix_filter_t *found;
    ipintercept_t *ipint, *tmp;
    uint8_t referenced = 0;
    size_t i, k;

    if (name == NULL) {
        return 0;
    }

    HASH_FIND(hh, state->interceptconf.ipcc_filters, name, strlen(name), found);
    if (!found) {
        snprintf(cinfo->answerstring, 4096, "%s <p>Request failed, as IPCC filter '%s' does not exist on this OpenLI provisioner. %s",
                update_failure_page_start, name, update_failure_page_end);
        cinfo->answercode = MHD_HTTP_NOT_FOUND;
        return 0;
    }

    if (cascade) {
        // if we're cascading, delete immediately so we can resolve the new
        // filter CIDRs for any affected intercept
        HASH_DELETE(hh, state->interceptconf.ipcc_filters, found);
        destroy_ipcc_prefix_filter(found);
    }

    // check if any intercepts are still using this filter
    HASH_ITER(hh_liid, state->interceptconf.ipintercepts, ipint, tmp) {
        i = 0;
        while (i < ipint->cc_exclude_group_count) {
            if (ipint->cc_exclude_groups[i] == NULL) {
                i++;
                continue;
            }

            if (strcmp(ipint->cc_exclude_groups[i], name) != 0) {
                i++;
                continue;
            }

            if (!cascade) {
                referenced = 1;
                break;
            }

            // remove the filter from the intercept and update the filter CIDRs
            // on the collectors
            free(ipint->cc_exclude_groups[i]);
            for (k = i; k < ipint->cc_exclude_group_count - 1; k++) {
                ipint->cc_exclude_groups[k] = ipint->cc_exclude_groups[k + 1];
            }
            ipint->cc_exclude_group_count--;

            resolve_ipcc_prefix_filter_for_ipintercept(&state->interceptconf,
                    ipint);

            // trigger an HI1 modified notification
            announce_hi1_notification_to_mediators(state, &(ipint->common),
                    ipint->username, HI1_LI_MODIFIED);

            // call modify_existing_intercept_options to trigger update of
            // collectors
            modify_existing_intercept_options(state, (void *)ipint,
                    OPENLI_PROTO_MODIFY_IPINTERCEPT);

            break;
        }

        if (!cascade && referenced) {
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>Cannot delete IPCC filter '%s' as it is still in use by at least one intercept. %s",
                    update_failure_page_start, name, update_failure_page_end);
            return -1;
        }

    }

    if (!cascade) {
        HASH_DELETE(hh, state->interceptconf.ipcc_filters, found);
        destroy_ipcc_prefix_filter(found);
    }

    logger(LOG_INFO,
            "OpenLI provisioner: removed IPCC filter '%s' successfully via update socket", name);

    return 1;
}


int remove_agency(update_con_info_t *cinfo, provision_state_t *state,
        const char *idstr) {

    prov_agency_t *found;
    ipintercept_t *ipint, *iptmp;
    emailintercept_t *mailint, *mailtmp;
    voipintercept_t *vint, *vtmp;

    HASH_FIND(hh, state->interceptconf.leas, idstr, strlen(idstr), found);

    if (found) {
        HASH_DEL(state->interceptconf.leas, found);
        withdraw_agency_from_mediators(state, found);
        withdraw_agency_from_collectors(state, found);

        HASH_ITER(hh_liid, state->interceptconf.emailintercepts, mailint,
                mailtmp) {
            if (strcmp(mailint->common.targetagency, idstr) == 0) {
                // Will perform another hash lookup, but that's not a big
                // deal in the overall scheme of things
                logger(LOG_INFO, "OpenLI: removing email intercept '%s' as its parent agency '%s' has been removed", mailint->common.liid, idstr);
                remove_email_intercept(cinfo, state, mailint->common.liid_key, 0);
            }
        }

        HASH_ITER(hh_liid, state->interceptconf.voipintercepts, vint,
                vtmp) {
            if (strcmp(vint->common.targetagency, idstr) == 0) {
                // Will perform another hash lookup, but that's not a big
                // deal in the overall scheme of things
                logger(LOG_INFO, "OpenLI: removing VoIP intercept '%s' as its parent agency '%s' has been removed", vint->common.liid, idstr);
                remove_voip_intercept(cinfo, state, vint->common.liid_key, 0);
            }
        }

        HASH_ITER(hh_liid, state->interceptconf.ipintercepts, ipint,
                iptmp) {
            if (strcmp(ipint->common.targetagency, idstr) == 0) {
                // Will perform another hash lookup, but that's not a big
                // deal in the overall scheme of things
                logger(LOG_INFO, "OpenLI: removing IP intercept '%s' as its parent agency '%s' has been removed", ipint->common.liid, idstr);
                remove_ip_intercept(cinfo, state, ipint->common.liid_key, 0);
            }
        }

        free_liagency(found->ag);
        free(found);
        logger(LOG_INFO, "OpenLI: removed agency '%s' via update socket.",
                idstr);
        return 1;
    }
    return 0;

}

int remove_defaultradius(update_con_info_t *cinfo UNUSED,
        provision_state_t *state, const char *idstr) {

    default_radius_user_t *found;

    HASH_FIND(hh, state->interceptconf.defradusers, idstr, strlen(idstr),
            found);

    if (found) {
        HASH_DELETE(hh, state->interceptconf.defradusers, found);
        withdraw_default_radius_username(state, found);
        free(found->name);
        free(found);
        logger(LOG_INFO, "OpenLI: removed default RADIUS username '%s' via update socket.",
                idstr);
        return 1;
    }
    return 0;
}

int remove_collector_udp_sink(update_con_info_t *cinfo,
        provision_state_t *state, const char *fullid) {

    char *copy, *tok;
    char *uuid, *ipaddr, *port;
    prov_collector_t *col;
    int ret = 0;

    copy = strdup(fullid);
    tok = strtok(copy, ",");
    if (!tok) {
        logger(LOG_INFO,
                "OpenLI: unable to remove UDP sink '%s' via update socket.",
                fullid);
        goto endremudp;
    }
    uuid = tok;

    tok = strtok(NULL, ",");
    if (!tok) {
        logger(LOG_INFO,
                "OpenLI: unable to remove UDP sink '%s' via update socket.",
                fullid);
        goto endremudp;
    }
    ipaddr = tok;

    tok = strtok(NULL, ",");
    if (!tok) {
        logger(LOG_INFO,
                "OpenLI: unable to remove UDP sink '%s' via update socket.",
                fullid);
        goto endremudp;
    }
    port = tok;

    remove_udpsink_from_clientdb(state, uuid, ipaddr, port);

    HASH_FIND(hh, state->collectors, uuid, strlen(uuid), col);
    if (!col) {
        goto endremudp;
    }
    if (announce_udpsink_removal_to_collector(state, col, ipaddr,
            port) < 0) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Failed to remove UDP sink from collector: %s (%s:%s). %s",
                update_failure_page_start, uuid, ipaddr, port,
                update_failure_page_end);
        ret = -1;
        goto endremudp;
    }
    ret = 1;
endremudp:
    free(copy);
    return ret;
}

int remove_x2x3_listener(update_con_info_t *cinfo, provision_state_t *state,
        const char *fullid) {

    char *copy, *tok;
    char *uuid, *ipaddr, *port;
    prov_collector_t *col;
    int ret = 0;

    copy = strdup(fullid);
    tok = strtok(copy, ",");
    if (!tok) {
        logger(LOG_INFO,
                "OpenLI: unable to remove X2X3 listener '%s' via update socket.",
                fullid);
        goto endremx2x3;
    }
    uuid = tok;

    tok = strtok(NULL, ",");
    if (!tok) {
        logger(LOG_INFO,
                "OpenLI: unable to remove X2X3 listener '%s' via update socket.",
                fullid);
        goto endremx2x3;
    }
    ipaddr = tok;

    tok = strtok(NULL, ",");
    if (!tok) {
        logger(LOG_INFO,
                "OpenLI: unable to remove X2X3 listener '%s' via update socket.",
                fullid);
        goto endremx2x3;
    }
    port = tok;

    remove_x2x3_listener_from_clientdb(state, uuid, ipaddr, port);

    HASH_FIND(hh, state->collectors, uuid, strlen(uuid), col);
    if (!col) {
        goto endremx2x3;
    }
    if (announce_x2x3_listener_removal_to_collector(state, col, ipaddr,
            port) < 0) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Failed to remove X2X3 listener from collector: %s (%s:%s). %s",
                update_failure_page_start, uuid, ipaddr, port,
                update_failure_page_end);
        ret = -1;
        goto endremx2x3;
    }
    ret = 1;
endremx2x3:
    free(copy);
    return ret;
}

int remove_vendormirror(update_con_info_t *cinfo, provision_state_t *state,
        const char *fullid) {

    char *copy, *tok;
    char *uuid, *vendorstr, *ipaddr, *portstr;
    prov_collector_t *col;
    uint8_t vtype;
    coreserver_t cs;
    int ret = -1;

    memset(&cs, 0, sizeof(cs));

    copy = strdup(fullid);
    tok = strtok(copy, ",");
    if (tok == NULL) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Vendor mirror deletion requires 4 comma-separated parameters: uuid,vendortype,ip,port. Received '%s'. %s",
                update_failure_page_start, fullid, update_failure_page_end);
        goto endremove;
    }
    uuid = tok;

    tok = strtok(NULL, ",");
    if (tok == NULL) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Vendor mirror deletion requires 4 comma-separated parameters: uuid,vendortype,ip,port. Received '%s'. %s",
                update_failure_page_start, fullid, update_failure_page_end);
        goto endremove;
    }
    vendorstr = tok;

    tok = strtok(NULL, ",");
    if (tok == NULL) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Vendor mirror deletion requires 4 comma-separated parameters: uuid,vendortype,ip,port. Received '%s'. %s",
                update_failure_page_start, fullid, update_failure_page_end);
        goto endremove;
    }
    ipaddr = tok;

    tok = strtok(NULL, ",");
    if (tok == NULL) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Vendor mirror deletion requires 4 comma-separated parameters: uuid,vendortype,ip,port. Received '%s'. %s",
                update_failure_page_start, fullid, update_failure_page_end);
        goto endremove;
    }
    portstr = tok;

    vtype = parse_vendormirror_type(vendorstr);
    if (vtype == OPENLI_CORE_SERVER_UNKNOWN) {
        logger(LOG_INFO, "OpenLI: unknown vendor type '%s' in vendor mirror removal request", vendorstr);
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Unknown vendor type in vendor mirror removal request. Received '%s' -- supported types are alumirror, jmirror, ciscomirror. %s",
                update_failure_page_start, vendorstr, update_failure_page_end);
        goto endremove;
    }

    cs.servertype = vtype;
    cs.ipstr = ipaddr;
    cs.portstr = portstr;

    if (construct_coreserver_key(&cs) == NULL) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Failed to construct core server key for vendor mirror. %s",
                update_failure_page_start, update_failure_page_end);
        goto endremove;
    }

    HASH_FIND(hh, state->collectors, uuid, strlen(uuid), col);
    if (!col) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Unknown or disconnected collector UUID: '%s'. %s",
                update_failure_page_start, uuid, update_failure_page_end);
        goto endremove;
    }

    if (announce_vendormirror_removal_from_collector(state, col, &cs) < 0) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Failed to remove vendor mirror from collector: %s (%s). %s",
                update_failure_page_start, uuid, cs.serverkey,
                update_failure_page_end);
        goto endremove;
    }

    ret = 1;

endremove:
    if (cs.serverkey) free(cs.serverkey);
    free(copy);
    return ret;
}

int remove_coreserver(update_con_info_t *cinfo UNUSED, provision_state_t *state,
        const char *idstr, uint8_t srvtype) {

    char search[1024];
    char addendum[64];
    coreserver_t *found = NULL;
    coreserver_t **src;
    char *tok, *saved, *copy;

    copy = strdup(idstr);
    /* check for case where the user has provided only one port in the key */
    tok = strtok(copy, "-");
    if (!tok) {
        logger(LOG_INFO,
                "OpenLI: unable to remove %s server %s via update socket.",
                coreserver_type_to_string(srvtype), idstr);
        free(copy);
        return 0;
    }
    tok = strtok(NULL, "-");
    if (!tok) {
        logger(LOG_INFO,
                "OpenLI: unable to remove %s server %s via update socket.",
                coreserver_type_to_string(srvtype), idstr);
        free(copy);
        return 0;
    }
    saved = tok;

    tok = strtok(NULL, "-");
    if (tok == NULL) {
        snprintf(addendum, 64, "-%s", saved);
    } else {
        addendum[0] = '\0';
    }

    snprintf(search, 1024, "%s%s-%s", idstr, addendum,
            coreserver_type_to_string(srvtype));

    free(copy);
    if (srvtype == OPENLI_CORE_SERVER_SIP) {
        HASH_FIND(hh, state->interceptconf.sipservers, search, strlen(search),
                found);
        src = &(state->interceptconf.sipservers);
    } else if (srvtype == OPENLI_CORE_SERVER_RADIUS) {
        HASH_FIND(hh, state->interceptconf.radiusservers, search,
                strlen(search), found);
        src = &(state->interceptconf.radiusservers);
    } else if (srvtype == OPENLI_CORE_SERVER_SMTP) {
        HASH_FIND(hh, state->interceptconf.smtpservers, search, strlen(search),
                found);
        src = &(state->interceptconf.smtpservers);
    } else if (srvtype == OPENLI_CORE_SERVER_IMAP) {
        HASH_FIND(hh, state->interceptconf.imapservers, search, strlen(search),
                found);
        src = &(state->interceptconf.imapservers);
    } else if (srvtype == OPENLI_CORE_SERVER_POP3) {
        HASH_FIND(hh, state->interceptconf.pop3servers, search, strlen(search),
                found);
        src = &(state->interceptconf.pop3servers);
    } else if (srvtype == OPENLI_CORE_SERVER_GTP) {
        HASH_FIND(hh, state->interceptconf.gtpservers, search, strlen(search),
                found);
        src = &(state->interceptconf.gtpservers);
    }

    if (found) {
        HASH_DEL(*src, found);
        announce_coreserver_change(state, found, false);
        free_single_coreserver(found);
        logger(LOG_INFO, "OpenLI: removed %s server %s via update socket.",
                coreserver_type_to_string(srvtype), idstr);
        return 1;
    } else {
        logger(LOG_INFO, "OpenLI: unable to remove %s server %s via update socket.",
                coreserver_type_to_string(srvtype), idstr);
    }

    return 0;
}

int add_new_defaultradius(update_con_info_t *cinfo, provision_state_t *state) {

    struct json_object *parsed = NULL;
    struct json_tokener *tknr;
    struct json_object *username;
    default_radius_user_t *raduser = NULL;
    default_radius_user_t *found = NULL;

    int parseerr = 0;
    tknr = json_tokener_new();

    parsed = json_tokener_parse_ex(tknr, cinfo->jsonbuffer, cinfo->jsonlen);

    if (parsed == NULL) {
        logger(LOG_INFO,
                "OpenLI: unable to parse JSON received over update socket: %s",
                json_tokener_error_desc(json_tokener_get_error(tknr)));
        snprintf(cinfo->answerstring, 4096,
                "%s <p>OpenLI provisioner was unable to parse JSON received over update socket: %s. %s",
                update_failure_page_start,
                json_tokener_error_desc(json_tokener_get_error(tknr)),
                update_failure_page_end);
        goto defraderr;
    }

    raduser = (default_radius_user_t *)calloc(1, sizeof(default_radius_user_t));
    raduser->awaitingconfirm = 1;

    json_object_object_get_ex(parsed, "username", &(username));

    EXTRACT_JSON_STRING_PARAM("username", "default RADIUS username",
            username, raduser->name, &parseerr, true);
    if (parseerr || raduser->name == NULL) {
        goto defraderr;
    }

    raduser->namelen = strlen(raduser->name);
    HASH_FIND(hh, state->interceptconf.defradusers, raduser->name,
            raduser->namelen, found);

    if (found) {
        free(raduser->name);
        free(raduser);
    } else {
        HASH_ADD_KEYPTR(hh, state->interceptconf.defradusers, raduser->name,
                raduser->namelen, raduser);
        announce_default_radius_username(state, raduser);

        logger(LOG_INFO, "OpenLI: added default RADIUS username '%s' via update socket.",
                raduser->name);
    }

    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return 0;

defraderr:
    if (raduser) {
        if (raduser->name) {
            free(raduser->name);
        }
        free(raduser);
    }
    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return -1;
}

int add_new_collector_udp_sink(update_con_info_t *cinfo,
        provision_state_t *state) {

    struct json_object *parsed = NULL;
    struct json_tokener *tknr;
    prov_collector_t *thiscol;

    struct json_object *ipaddr;
    struct json_object *port;
    struct json_object *uuid;

    char *ipaddr_str = NULL;
    char *port_str = NULL;
    char *uuid_str = NULL;

    int parseerr = 0;
    int ret = -1;

    tknr = json_tokener_new();

    parsed = json_tokener_parse_ex(tknr, cinfo->jsonbuffer, cinfo->jsonlen);
    if (parsed == NULL) {
        logger(LOG_INFO,
                "OpenLI: unable to parse JSON received over update socket: %s",
                json_tokener_error_desc(json_tokener_get_error(tknr)));
        snprintf(cinfo->answerstring, 4096,
                "%s <p>OpenLI provisioner was unable to parse JSON received over update socket: %s. %s",
                update_failure_page_start,
                json_tokener_error_desc(json_tokener_get_error(tknr)),
                update_failure_page_end);
        goto x2x3err;
    }

    json_object_object_get_ex(parsed, "uuid", &(uuid));
    json_object_object_get_ex(parsed, "ipaddress", &(ipaddr));
    json_object_object_get_ex(parsed, "port", &(port));

    EXTRACT_JSON_STRING_PARAM("ipaddress", "UDP Sink", ipaddr,
            ipaddr_str, &parseerr, true);
    EXTRACT_JSON_STRING_PARAM("port", "UDP Sink", port,
            port_str, &parseerr, true);
    EXTRACT_JSON_STRING_PARAM("uuid", "UDP Sink", uuid,
            uuid_str, &parseerr, true);

    if (parseerr) {
        goto x2x3err;
    }

    HASH_FIND(hh, state->collectors, uuid_str, strlen(uuid_str), thiscol);
    if (thiscol) {
        if (announce_udpsink_to_collector(state, thiscol, ipaddr_str,
                port_str) < 0) {
            goto x2x3err;
        }
        update_udp_sink_row(state, thiscol, ipaddr_str, port_str, 0);
    }

    ret = 0;

x2x3err:
    if (ipaddr_str) free(ipaddr_str);
    if (port_str) free(port_str);
    if (uuid_str) free(uuid_str);

    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return ret;
}

int add_new_x2x3_listener(update_con_info_t *cinfo, provision_state_t *state) {
    struct json_object *parsed = NULL;
    struct json_tokener *tknr;
    prov_collector_t *thiscol;

    struct json_object *ipaddr;
    struct json_object *port;
    struct json_object *uuid;

    char *ipaddr_str = NULL;
    char *port_str = NULL;
    char *uuid_str = NULL;

    int parseerr = 0;
    int ret = -1;

    tknr = json_tokener_new();

    parsed = json_tokener_parse_ex(tknr, cinfo->jsonbuffer, cinfo->jsonlen);
    if (parsed == NULL) {
        logger(LOG_INFO,
                "OpenLI: unable to parse JSON received over update socket: %s",
                json_tokener_error_desc(json_tokener_get_error(tknr)));
        snprintf(cinfo->answerstring, 4096,
                "%s <p>OpenLI provisioner was unable to parse JSON received over update socket: %s. %s",
                update_failure_page_start,
                json_tokener_error_desc(json_tokener_get_error(tknr)),
                update_failure_page_end);
        goto x2x3err;
    }

    json_object_object_get_ex(parsed, "uuid", &(uuid));
    json_object_object_get_ex(parsed, "ipaddress", &(ipaddr));
    json_object_object_get_ex(parsed, "port", &(port));

    EXTRACT_JSON_STRING_PARAM("ipaddress", "X2X3 listener", ipaddr,
            ipaddr_str, &parseerr, true);
    EXTRACT_JSON_STRING_PARAM("port", "X2X3 listener", port,
            port_str, &parseerr, true);
    EXTRACT_JSON_STRING_PARAM("uuid", "X2X3 listener", uuid,
            uuid_str, &parseerr, true);

    if (parseerr) {
        goto x2x3err;
    }

    HASH_FIND(hh, state->collectors, uuid_str, strlen(uuid_str), thiscol);
    if (thiscol) {
        if (announce_x2x3_listener_to_collector(state, thiscol, ipaddr_str,
                port_str) < 0) {
            goto x2x3err;
        }
    }

    ret = 0;

x2x3err:
    if (ipaddr_str) free(ipaddr_str);
    if (port_str) free(port_str);
    if (uuid_str) free(uuid_str);

    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return ret;
}

int add_new_vendormirror(update_con_info_t *cinfo, provision_state_t *state) {
    struct json_object *parsed = NULL;
    struct json_tokener *tknr;
    prov_collector_t *thiscol = NULL;

    struct json_object *ipaddr = NULL, *port = NULL, *uuid = NULL;
    struct json_object *vendor = NULL;
    char *ipaddr_str = NULL, *port_str = NULL, *uuid_str = NULL;
    char *vendor_str = NULL;
    uint8_t vtype = OPENLI_CORE_SERVER_UNKNOWN;
    coreserver_t *cs = NULL;

    int parseerr = 0;
    int ret = -1;

    tknr = json_tokener_new();
    parsed = json_tokener_parse_ex(tknr, cinfo->jsonbuffer, cinfo->jsonlen);
    if (parsed == NULL) {
        logger(LOG_INFO,
                "OpenLI: unable to parse JSON received over update socket: %s",
                json_tokener_error_desc(json_tokener_get_error(tknr)));
        snprintf(cinfo->answerstring, 4096,
                "%s <p>OpenLI provisioner was unable to parse vendor mirror JSON received over update socket: %s. %s",
                update_failure_page_start,
                json_tokener_error_desc(json_tokener_get_error(tknr)),
                update_failure_page_end);
        goto mirrorerr;
    }

    json_object_object_get_ex(parsed, "uuid", &(uuid));
    json_object_object_get_ex(parsed, "ipaddress", &(ipaddr));
    json_object_object_get_ex(parsed, "port", &(port));
    json_object_object_get_ex(parsed, "type", &(vendor));

    EXTRACT_JSON_STRING_PARAM("ipaddress", "Vendor Mirror", ipaddr,
            ipaddr_str, &parseerr, true);
    EXTRACT_JSON_STRING_PARAM("port", "Vendor Mirror", port,
            port_str, &parseerr, true);
    EXTRACT_JSON_STRING_PARAM("uuid", "Vendor Mirror", uuid,
            uuid_str, &parseerr, true);
    EXTRACT_JSON_STRING_PARAM("type", "Vendor Mirror", vendor,
            vendor_str, &parseerr, true);

    if (parseerr) goto mirrorerr;

    vtype = parse_vendormirror_type(vendor_str);
    if (vtype == OPENLI_CORE_SERVER_UNKNOWN) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Unknown vendor mirror type '%s'. Supported types are: alumirror, jmirror, ciscomirror. %s",
                update_failure_page_start, vendor_str, update_failure_page_end);
        goto mirrorerr;
    }

    cs = calloc(1, sizeof(coreserver_t));
    cs->servertype = vtype;
    cs->ipstr = strdup(ipaddr_str);
    cs->lower_portstr = strdup(port_str);
    cs->upper_portstr = strdup(port_str);
    cs->portstr = strdup(port_str);

    if (construct_coreserver_key(cs) == NULL) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Unable to construct core server key for vendor mirror. %s",
                update_failure_page_start, update_failure_page_end);
        goto mirrorerr;
    }

    HASH_FIND(hh, state->collectors, uuid_str, strlen(uuid_str), thiscol);
    if (!thiscol) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Unknown collector UUID: '%s'. %s",
                update_failure_page_start, uuid_str, update_failure_page_end);
        goto mirrorerr;
    }

    if (announce_vendormirror_to_collector(state, thiscol, cs) < 0) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Error when sending vendor mirror announcement to collector '%s'. %s",
                update_failure_page_start, uuid_str, update_failure_page_end);
        goto mirrorerr;
    }

    ret = 0;

mirrorerr:
    if (cs) free_single_coreserver(cs);
    if (uuid_str) free(uuid_str);
    if (port_str) free(port_str);
    if (vendor_str) free(vendor_str);
    if (ipaddr_str) free(ipaddr_str);
    if (parsed) json_object_put(parsed);
    json_tokener_free(tknr);
    return ret;

}

int add_new_ipcc_filter(update_con_info_t *cinfo, provision_state_t *state) {
    struct json_tokener *tknr;
    struct json_object *parsed = NULL;
    ipcc_prefix_filter_t *found = NULL;
    ipcc_prefix_filter_t *newflt = NULL;
    int parseerr = 0;
    size_t i;

    struct json_object *groupname;
    struct json_object *prefixes;

    tknr = json_tokener_new();
    parsed = json_tokener_parse_ex(tknr, cinfo->jsonbuffer, cinfo->jsonlen);
    if (parsed == NULL) {
        logger(LOG_INFO,
                "OpenLI: unable to parse JSON received over update socket: %s",
                json_tokener_error_desc(json_tokener_get_error(tknr)));
        snprintf(cinfo->answerstring, 4096,
                "%s <p>OpenLI provisioner was unable to parse IPCC filter JSON received over update socket: %s. %s",
                update_failure_page_start,
                json_tokener_error_desc(json_tokener_get_error(tknr)),
                update_failure_page_end);
        goto flterr;
    }
    newflt = calloc(1, sizeof(ipcc_prefix_filter_t));

    json_object_object_get_ex(parsed, "name", &(groupname));
    json_object_object_get_ex(parsed, "prefixes", &(prefixes));

    EXTRACT_JSON_STRING_PARAM("name", "IPCC filter", groupname,
            newflt->group_name, &parseerr, true);
    if (parseerr) {
        goto flterr;
    }

    if (prefixes == NULL) {
        logger(LOG_INFO,
                "OpenLI update socket: IPCC prefix filters must contain a 'prefixes' sequence");
        snprintf(cinfo->answerstring, 4096,
                "%s <p>IPCC prefix filters must contain a 'prefixes' sequence. %s",
                update_failure_page_start,
                update_failure_page_end);
        goto flterr;

    }

    if (json_object_get_type(prefixes) != json_type_array) {
        logger(LOG_INFO,
                "OpenLI update socket: 'prefixes' for an IPCC filter must be expressed as a JSON array");
        snprintf(cinfo->answerstring, 4096,
                "%s <p>'prefixes' for an IPCC filter must be expressed as a JSON array. %s",
                update_failure_page_start,
                update_failure_page_end);
        goto flterr;

    }

    if (json_object_array_length(prefixes) == 0) {
        logger(LOG_INFO,
                "OpenLI update socket: 'prefixes' sequence for an IPCC filter must not be empty");
        snprintf(cinfo->answerstring, 4096,
                "%s <p>'prefixes' sequence for an IPCC filter must not be empty. %s",
                update_failure_page_start,
                update_failure_page_end);
        goto flterr;
    }

    for (i = 0; i < (size_t)json_object_array_length(prefixes); i++) {
        struct json_object *jobj;
        int family;
        uint8_t addr[INET6_ADDRSTRLEN];
        uint8_t pfxlen;
        jobj = json_object_array_get_idx(prefixes, i);

        if (json_object_get_type(jobj) != json_type_string) {
            logger(LOG_INFO,
                "OpenLI update socket: each entry in the 'prefixes' sequence for an IPCC filter must be expressed as a string");
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>Each entry in the 'prefixes' sequence for an IPCC filter must be expressed as a string. %s",
                    update_failure_page_start,
                    update_failure_page_end);
            goto flterr;
        }

        newflt->pfx_count ++;
        newflt->pfx_cidrs = realloc(newflt->pfx_cidrs,
                newflt->pfx_count * sizeof(char *));
        EXTRACT_JSON_STRING_PARAM("prefix", "IPCC filter", jobj,
                newflt->pfx_cidrs[newflt->pfx_count - 1], &parseerr, true);

        if (parseerr) {
            goto flterr;
        }

        if (parse_ipcc_prefix(newflt->pfx_cidrs[newflt->pfx_count - 1],
                &family, addr, &pfxlen) < 0) {
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>Each entry in the 'prefixes' sequence for an IPCC filter must be a valid CIDR  -- failing prefix is '%s'. %s",
                    update_failure_page_start,
                    newflt->pfx_cidrs[newflt->pfx_count - 1],
                    update_failure_page_end);
            goto flterr;
        }

    }

    HASH_FIND(hh, state->interceptconf.ipcc_filters, newflt->group_name,
            strlen(newflt->group_name), found);
    if (found) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>IPCC filter '%s' already exists, use PUT to modify. %s",
                update_failure_page_start, found->group_name,
                update_failure_page_end);
        goto flterr;
    }
    HASH_ADD_KEYPTR(hh, state->interceptconf.ipcc_filters, newflt->group_name,
            strlen(newflt->group_name), newflt);

    // no need to announce anything, as this is just local state used to
    // determine the right CIDRs to include when an intercept is added/changed

    logger(LOG_INFO,
            "OpenLI provisioner: added new IPCC filter '%s' via update socket.",
            newflt->group_name);

    if (parsed) json_object_put(parsed);
    json_tokener_free(tknr);
    return 0;

flterr:
    if (newflt) destroy_ipcc_prefix_filter(newflt);
    if (parsed) json_object_put(parsed);
    json_tokener_free(tknr);
    return -1;

}

int modify_ipcc_filter(update_con_info_t *cinfo, provision_state_t *state) {
    struct json_tokener *tknr;
    struct json_object *parsed = NULL;
    ipcc_prefix_filter_t *found = NULL, *flt = NULL;
    int parseerr = 0;
    size_t i;
    ipintercept_t *ipint, *tmp;
    struct json_object *groupname;
    struct json_object *prefixes;
    char *namestr = NULL;

    tknr = json_tokener_new();
    parsed = json_tokener_parse_ex(tknr, cinfo->jsonbuffer, cinfo->jsonlen);
    if (parsed == NULL) {
        logger(LOG_INFO,
                "OpenLI: unable to parse JSON received over update socket: %s",
                json_tokener_error_desc(json_tokener_get_error(tknr)));
        snprintf(cinfo->answerstring, 4096,
                "%s <p>OpenLI provisioner was unable to parse IPCC filter JSON received over update socket: %s. %s",
                update_failure_page_start,
                json_tokener_error_desc(json_tokener_get_error(tknr)),
                update_failure_page_end);
        goto flterr;
    }

    json_object_object_get_ex(parsed, "name", &(groupname));
    EXTRACT_JSON_STRING_PARAM("name", "IPCC filter", groupname, namestr,
            &parseerr, true);

    if (!namestr || parseerr) {
        goto flterr;
    }

    HASH_FIND(hh, state->interceptconf.ipcc_filters, namestr, strlen(namestr),
            found);
    if (!found) {
        json_object_put(parsed);
        json_tokener_free(tknr);
        if (namestr) free(namestr);
        return add_new_ipcc_filter(cinfo, state);
    }

    json_object_object_get_ex(parsed, "prefixes", &(prefixes));

    if (prefixes == NULL) {
        logger(LOG_INFO,
                "OpenLI update socket: IPCC prefix filters must contain a 'prefixes' sequence");
        snprintf(cinfo->answerstring, 4096,
                "%s <p>IPCC prefix filters must contain a 'prefixes' sequence. %s",
                update_failure_page_start,
                update_failure_page_end);
        goto flterr;

    }

    if (json_object_get_type(prefixes) != json_type_array) {
        logger(LOG_INFO,
                "OpenLI update socket: 'prefixes' for an IPCC filter must be expressed as a JSON array");
        snprintf(cinfo->answerstring, 4096,
                "%s <p>'prefixes' for an IPCC filter must be expressed as a JSON array. %s",
                update_failure_page_start,
                update_failure_page_end);
        goto flterr;

    }

    if (json_object_array_length(prefixes) == 0) {
        logger(LOG_INFO,
                "OpenLI update socket: 'prefixes' sequence for an IPCC filter must not be empty");
        snprintf(cinfo->answerstring, 4096,
                "%s <p>'prefixes' sequence for an IPCC filter must not be empty. %s",
                update_failure_page_start,
                update_failure_page_end);
        goto flterr;
    }

    flt = calloc(1, sizeof(ipcc_prefix_filter_t));
    flt->group_name = namestr;
    namestr = NULL;

    for (i = 0; i < (size_t)json_object_array_length(prefixes); i++) {
        struct json_object *jobj;
        int family;
        uint8_t pfxlen;
        uint8_t addr[INET6_ADDRSTRLEN];

        jobj = json_object_array_get_idx(prefixes, i);

        if (json_object_get_type(jobj) != json_type_string) {
            logger(LOG_INFO,
                "OpenLI update socket: each entry in the 'prefixes' sequence for an IPCC filter must be expressed as a string");
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>Each entry in the 'prefixes' sequence for an IPCC filter must be expressed as a string. %s",
                    update_failure_page_start,
                    update_failure_page_end);
            goto flterr;
        }

        flt->pfx_count ++;
        flt->pfx_cidrs = realloc(flt->pfx_cidrs,
                flt->pfx_count * sizeof(char *));
        EXTRACT_JSON_STRING_PARAM("prefix", "IPCC filter", jobj,
                flt->pfx_cidrs[flt->pfx_count - 1], &parseerr, true);
        if (parseerr) {
            goto flterr;
        }
        if (parse_ipcc_prefix(flt->pfx_cidrs[flt->pfx_count - 1],
                &family, addr, &pfxlen) < 0) {
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>Each entry in the 'prefixes' sequence for an IPCC filter must be a valid CIDR  -- failing prefix is '%s'. %s",
                    update_failure_page_start,
                    flt->pfx_cidrs[flt->pfx_count - 1],
                    update_failure_page_end);
            goto flterr;
        }
    }

    if (compare_ipcc_prefix_filter_cidrs(found, flt) == 0) {
        // no change, just ignore
        if (flt) destroy_ipcc_prefix_filter(flt);
        if (parsed) json_object_put(parsed);
        json_tokener_free(tknr);
        return 0;
    }

    // replace existing entry with the new one
    HASH_DELETE(hh, state->interceptconf.ipcc_filters, found);
    HASH_ADD_KEYPTR(hh, state->interceptconf.ipcc_filters, flt->group_name,
            strlen(flt->group_name), flt);
    destroy_ipcc_prefix_filter(found);

    HASH_ITER(hh_liid, state->interceptconf.ipintercepts, ipint, tmp) {
        for (i = 0; i < ipint->cc_exclude_group_count; i++) {
            if (ipint->cc_exclude_groups[i] == NULL) {
                continue;
            }
            if (strcmp(ipint->cc_exclude_groups[i], flt->group_name) != 0) {
                continue;
            }

            // clear and regenerate all filter CIDRs for this intercept
            resolve_ipcc_prefix_filter_for_ipintercept(&state->interceptconf,
                    ipint);

            // trigger an HI1 modified notification
            announce_hi1_notification_to_mediators(state, &(ipint->common),
                    ipint->username, HI1_LI_MODIFIED);

            // call modify_existing_intercept_options to trigger update of
            // collectors
            modify_existing_intercept_options(state, (void *)ipint,
                    OPENLI_PROTO_MODIFY_IPINTERCEPT);
            break;
        }
    }


    if (parsed) json_object_put(parsed);
    json_tokener_free(tknr);
    return 1;

flterr:
    if (namestr) free(namestr);
    if (flt) destroy_ipcc_prefix_filter(flt);
    if (parsed) json_object_put(parsed);
    json_tokener_free(tknr);
    return -1;


}

int add_new_coreserver(update_con_info_t *cinfo, provision_state_t *state,
        uint8_t srvtype) {

    struct json_object *parsed = NULL;
    struct json_tokener *tknr;
    coreserver_t *found = NULL;
    coreserver_t *new_cs = NULL;
    struct json_object *ipaddr;
    struct json_object *port;
    struct json_object *upper_port;
    struct json_object *lower_port;

    char srvstring[1024];

    int parseerr = 0;
    tknr = json_tokener_new();

    parsed = json_tokener_parse_ex(tknr, cinfo->jsonbuffer, cinfo->jsonlen);
    if (parsed == NULL) {
        logger(LOG_INFO,
                "OpenLI: unable to parse JSON received over update socket: %s",
                json_tokener_error_desc(json_tokener_get_error(tknr)));
        snprintf(cinfo->answerstring, 4096,
                "%s <p>OpenLI provisioner was unable to parse JSON received over update socket: %s. %s",
                update_failure_page_start,
                json_tokener_error_desc(json_tokener_get_error(tknr)),
                update_failure_page_end);
        goto cserr;
    }

    new_cs = (coreserver_t *)calloc(1, sizeof(coreserver_t));
    new_cs->servertype = srvtype;
    new_cs->awaitingconfirm = 1;

    json_object_object_get_ex(parsed, "ipaddress", &(ipaddr));
    json_object_object_get_ex(parsed, "port", &(port));
    json_object_object_get_ex(parsed, "port_upper", &(upper_port));
    json_object_object_get_ex(parsed, "port_lower", &(lower_port));

    snprintf(srvstring, 1024, "%s server",
            coreserver_type_to_string(srvtype));

    EXTRACT_JSON_STRING_PARAM("ipaddress", srvstring, ipaddr,
            new_cs->ipstr, &parseerr, true);
    EXTRACT_JSON_STRING_PARAM("port", srvstring, port,
            new_cs->portstr, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("port_upper", srvstring, upper_port,
            new_cs->upper_portstr, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("port_lower", srvstring, lower_port,
            new_cs->lower_portstr, &parseerr, false);

    if (parseerr) {
        goto cserr;
    }

    if (construct_coreserver_key(new_cs) == NULL) {
        logger(LOG_INFO,
                "OpenLI: unable to create %s from provided JSON record.", srvstring);
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Unable to create %s entity from JSON record provided over update socket. %s",
                update_failure_page_start, srvstring, update_failure_page_end);
        goto cserr;
    }

    if (srvtype == OPENLI_CORE_SERVER_SIP) {
        HASH_FIND(hh, state->interceptconf.sipservers, new_cs->serverkey,
                strlen(new_cs->serverkey), found);
    } else if (srvtype == OPENLI_CORE_SERVER_RADIUS) {
        HASH_FIND(hh, state->interceptconf.radiusservers, new_cs->serverkey,
                strlen(new_cs->serverkey), found);
    } else if (srvtype == OPENLI_CORE_SERVER_SMTP) {
        HASH_FIND(hh, state->interceptconf.smtpservers, new_cs->serverkey,
                strlen(new_cs->serverkey), found);
    } else if (srvtype == OPENLI_CORE_SERVER_IMAP) {
        HASH_FIND(hh, state->interceptconf.imapservers, new_cs->serverkey,
                strlen(new_cs->serverkey), found);
    } else if (srvtype == OPENLI_CORE_SERVER_POP3) {
        HASH_FIND(hh, state->interceptconf.pop3servers, new_cs->serverkey,
                strlen(new_cs->serverkey), found);
    } else if (srvtype == OPENLI_CORE_SERVER_GTP) {
        HASH_FIND(hh, state->interceptconf.gtpservers, new_cs->serverkey,
                strlen(new_cs->serverkey), found);
    }

    if (found) {
        free_single_coreserver(new_cs);
    } else {
        if (srvtype == OPENLI_CORE_SERVER_SIP) {
            HASH_ADD_KEYPTR(hh, state->interceptconf.sipservers,
                    new_cs->serverkey, strlen(new_cs->serverkey), new_cs);
        } else if (srvtype == OPENLI_CORE_SERVER_RADIUS) {
            HASH_ADD_KEYPTR(hh, state->interceptconf.radiusservers,
                    new_cs->serverkey, strlen(new_cs->serverkey), new_cs);
        } else if (srvtype == OPENLI_CORE_SERVER_SMTP) {
            HASH_ADD_KEYPTR(hh, state->interceptconf.smtpservers,
                    new_cs->serverkey, strlen(new_cs->serverkey), new_cs);
        } else if (srvtype == OPENLI_CORE_SERVER_IMAP) {
            HASH_ADD_KEYPTR(hh, state->interceptconf.imapservers,
                    new_cs->serverkey, strlen(new_cs->serverkey), new_cs);
        } else if (srvtype == OPENLI_CORE_SERVER_POP3) {
            HASH_ADD_KEYPTR(hh, state->interceptconf.pop3servers,
                    new_cs->serverkey, strlen(new_cs->serverkey), new_cs);
        } else if (srvtype == OPENLI_CORE_SERVER_GTP) {
            HASH_ADD_KEYPTR(hh, state->interceptconf.gtpservers,
                    new_cs->serverkey, strlen(new_cs->serverkey), new_cs);
        } else {
            logger(LOG_INFO, "OpenLI: update socket received unexpected core server update (type = %u)", srvtype);
            goto cserr;
        }

        announce_coreserver_change(state, new_cs, true);
        logger(LOG_INFO, "OpenLI: added %s '%s' via update socket.",
                srvstring, new_cs->serverkey);
    }

    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return 0;

cserr:
    if (new_cs) {
        free_single_coreserver(new_cs);
    }
    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return -1;

}

static int parse_emailintercept_targets(emailintercept_t *mailint,
        struct json_object *jsontargets, update_con_info_t *cinfo) {

    email_target_t *newtgt, *found;
    struct json_object *jobj;
    struct json_object *address;
    int parseerr = 0, tgtcnt;
    size_t i;

    newtgt = NULL;
    tgtcnt = 0;

    if (json_object_get_type(jsontargets) != json_type_array) {
        logger(LOG_INFO, "OpenLI update socket: 'targets' for an Email intercept must be expressed as a JSON array");
        snprintf(cinfo->answerstring, 4096, "%s <p>The 'targets' members for a Email intercept must be expressed as a JSON array. %s",
                update_failure_page_start, update_failure_page_end);
        goto targeterr;
    }

    for (i = 0; i < (size_t)json_object_array_length(jsontargets); i++) {
        jobj = json_object_array_get_idx(jsontargets, i);

        json_object_object_get_ex(jobj, "address", &(address));

        newtgt = (email_target_t *)calloc(1, sizeof(email_target_t));
        newtgt->awaitingconfirm = 1;

        EXTRACT_JSON_STRING_PARAM("address", "Email intercept target",
                address, newtgt->address, &parseerr, true);

        if (parseerr) {
            goto targeterr;
        }

        HASH_FIND(hh, mailint->targets, newtgt->address,
                strlen(newtgt->address), found);

        if (found) {
            free(newtgt->address);
            free(newtgt);
            continue;
        }

        tgtcnt ++;
        HASH_ADD_KEYPTR(hh, mailint->targets, newtgt->address,
                strlen(newtgt->address), newtgt);
    }

    return tgtcnt;

targeterr:
    if (newtgt) {
        if (newtgt->address) {
            free(newtgt->address);
        }
        free(newtgt);
    }
    return -1;

}

static int parse_voipintercept_siptargets(voipintercept_t *vint,
        struct json_object *jsontargets, update_con_info_t *cinfo) {

    openli_sip_identity_t *newtgt;
    struct json_object *jobj;
    struct json_object *username, *realm;
    int parseerr = 0, tgtcnt;
    size_t i;

    newtgt = NULL;
    tgtcnt = 0;

    if (json_object_get_type(jsontargets) != json_type_array) {
        logger(LOG_INFO, "OpenLI update socket: 'siptargets' for a VOIP intercept must be expressed as a JSON array");
        snprintf(cinfo->answerstring, 4096, "%s <p>The 'siptargets' members for a VOIP intercept must be expressed as a JSON array. %s",
                update_failure_page_start, update_failure_page_end);
        goto siptargeterr;
    }

    for (i = 0; i < (size_t)json_object_array_length(jsontargets); i++) {
        jobj = json_object_array_get_idx(jsontargets, i);

        json_object_object_get_ex(jobj, "username", &(username));
        json_object_object_get_ex(jobj, "realm", &(realm));

        newtgt = (openli_sip_identity_t *)calloc(1,
                sizeof(openli_sip_identity_t));
        newtgt->awaitingconfirm = 1;

        EXTRACT_JSON_STRING_PARAM("username", "VOIP intercept SIP target",
                username, newtgt->username, &parseerr, true);
        EXTRACT_JSON_STRING_PARAM("realm", "VOIP intercept SIP target",
                realm, newtgt->realm, &parseerr, false);

        if (parseerr) {
            goto siptargeterr;
        }

        newtgt->username_len = strlen(newtgt->username);
        if (newtgt->realm) {
            newtgt->realm_len = strlen(newtgt->realm);
        }

        tgtcnt ++;
        libtrace_list_push_back(vint->targets, &newtgt);
    }

    return tgtcnt;

siptargeterr:
    if (newtgt) {
        if (newtgt->username) {
            free(newtgt->username);
        }
        if (newtgt->realm) {
            free(newtgt->realm);
        }
        free(newtgt);
    }
    return -1;

}

static int parse_agency_integrity_options(liagency_t *newag,
        struct json_object *integrity, update_con_info_t *cinfo) {

    int parseerr = 0;
    struct json_object *enabled, *hash_method, *hash_timeout, *sign_method;
    struct json_object *sign_timeout, *sign_hashlimit, *hash_pdulimit;

    if (json_object_get_type(integrity) != json_type_object) {
        logger(LOG_INFO, "OpenLI update socket: 'integrity' for an agency must be expressed as a JSON object");
        snprintf(cinfo->answerstring, 4096, "%s <p>The 'integrity' member of an agency must be expressed as a JSON object. %s",
                update_failure_page_start, update_failure_page_end);
        goto integrityerr;
    }

    enabled = hash_method = hash_timeout = NULL;
    sign_timeout = sign_hashlimit = hash_pdulimit = NULL;

    json_object_object_get_ex(integrity, "enabled", &enabled);
    json_object_object_get_ex(integrity, "hashmethod", &hash_method);
    json_object_object_get_ex(integrity, "signedhashmethod", &sign_method);
    json_object_object_get_ex(integrity, "hashtimeout", &hash_timeout);
    json_object_object_get_ex(integrity, "datapducount", &hash_pdulimit);
    json_object_object_get_ex(integrity, "signtimeout", &sign_timeout);
    json_object_object_get_ex(integrity, "hashpducount", &sign_hashlimit);

    if (enabled) {
        json_bool isset = json_object_get_boolean(enabled);
        if (isset) {
            newag->digest.required = 1;
        } else {
            newag->digest.required = 0;
        }
    }

    if (hash_method) {
        char *hashmethodstr = NULL;
        EXTRACT_JSON_STRING_PARAM("hashmethod", "Agency Digest Hash method",
                hash_method, hashmethodstr, &parseerr, false);
        if (hashmethodstr) {
            newag->digest.hash_method =
                    map_digest_hash_method_string(hashmethodstr);
            free(hashmethodstr);
        }
    }

    if (sign_method) {
        char *hashmethodstr = NULL;
        EXTRACT_JSON_STRING_PARAM("signedhashmethod",
                "Agency Signature Hash method",
                sign_method, hashmethodstr, &parseerr, false);
        if (hashmethodstr) {
            newag->digest.sign_method =
                    map_digest_hash_method_string(hashmethodstr);
            free(hashmethodstr);
        }
    }

    EXTRACT_JSON_INT_PARAM("hashtimeout", "Agency Digest Hash timeout",
            hash_timeout, newag->digest.hash_timeout, &parseerr, 1,
            1000000, false);
    EXTRACT_JSON_INT_PARAM("datapducount", "Agency Digest Hash PDU limit",
            hash_pdulimit, newag->digest.hash_pdulimit, &parseerr, 1,
            1000000, false);
    EXTRACT_JSON_INT_PARAM("signtimeout", "Agency Digest Signature timeout",
            sign_timeout, newag->digest.sign_timeout, &parseerr, 1,
            1000000, false);
    EXTRACT_JSON_INT_PARAM("hashpducount", "Agency Digest Signature hash limit",
            sign_hashlimit, newag->digest.sign_hashlimit, &parseerr, 1,
            1000000, false);

    if (parseerr) {
        goto integrityerr;
    }

    return 0;

integrityerr:
    return -1;
}

static int parse_ipintercept_udpsinks(ipintercept_t *ipint,
        struct json_object *jsonsinks, update_con_info_t *cinfo) {

    intercept_udp_sink_t *newsink = NULL, *existing = NULL;
    struct json_object *sinkobj;
    struct json_object *colid, *addr, *port, *encap, *dir, *cin, *srcport;
    struct json_object *srchost;
    int parseerr = 0;
    size_t i;
    char *dirstring = NULL;
    char *encapstring = NULL;
    char keybuf[1024];

    if (json_object_get_type(jsonsinks) != json_type_array) {
        logger(LOG_INFO, "OpenLI update socket: 'udpsinks' for an IP intercept must be expressed as a JSON array");
        snprintf(cinfo->answerstring, 4096, "%s <p>The 'udpsinks' member for an IP intercept must be expressed as a JSON array. %s",
                update_failure_page_start, update_failure_page_end);
        goto sinkerr;
    }

    for (i = 0; i < (size_t)json_object_array_length(jsonsinks); i++) {
        sinkobj = json_object_array_get_idx(jsonsinks, i);

        json_object_object_get_ex(sinkobj, "collectorid", &(colid));
        json_object_object_get_ex(sinkobj, "listenaddr", &(addr));
        json_object_object_get_ex(sinkobj, "listenport", &(port));
        json_object_object_get_ex(sinkobj, "encapsulation", &(encap));
        json_object_object_get_ex(sinkobj, "direction", &(dir));
        json_object_object_get_ex(sinkobj, "sessionid", &(cin));
        json_object_object_get_ex(sinkobj, "sourcehost", &(srchost));
        json_object_object_get_ex(sinkobj, "sourceport", &(srcport));

        newsink = calloc(1, sizeof(intercept_udp_sink_t));
        newsink->awaitingconfirm = 1;
        newsink->enabled = 1;
        newsink->direction = 0xff;
        newsink->encapfmt = 0xff;
        newsink->cin = 0xFFFFFFFF;

        EXTRACT_JSON_STRING_PARAM("collectorid", "Collector ID", colid,
                newsink->collectorid, &parseerr, true);
        EXTRACT_JSON_STRING_PARAM("listenaddr", "Listening Address", addr,
                newsink->listenaddr, &parseerr, true);
        EXTRACT_JSON_STRING_PARAM("listenport", "Listening Port", port,
                newsink->listenport, &parseerr, true);
        EXTRACT_JSON_STRING_PARAM("sourcehost", "Source Host", srchost,
                newsink->sourcehost, &parseerr, false);
        EXTRACT_JSON_STRING_PARAM("sourceport", "Source Port", srcport,
                newsink->sourceport, &parseerr, false);
        EXTRACT_JSON_STRING_PARAM("direction", "Direction", dir,
                dirstring, &parseerr, false);
        EXTRACT_JSON_STRING_PARAM("encapsulation", "Encapsulation", encap,
                encapstring, &parseerr, false);
        EXTRACT_JSON_INT_PARAM("sessionid", "CIN", cin, newsink->cin,
                &parseerr, 0, 0xFFFFFFFE, false);

        if (strchr(newsink->collectorid, ',') != NULL) {
            snprintf(cinfo->answerstring, 4096, "%s <p>The 'collectorid' member of an IP intercept UDP sink must not contain a comma character %s",
                    update_failure_page_start, update_failure_page_end);
            parseerr = 1;
        }

        if (strchr(newsink->listenaddr, ',') != NULL) {
            snprintf(cinfo->answerstring, 4096, "%s <p>The 'listenaddr' member of an IP intercept UDP sink must not contain a comma character %s",
                    update_failure_page_start, update_failure_page_end);
            parseerr = 1;
        }

        if (strchr(newsink->listenport, ',') != NULL) {
            snprintf(cinfo->answerstring, 4096, "%s <p>The 'listenport' member of an IP intercept UDP sink must not contain a comma character %s",
                    update_failure_page_start, update_failure_page_end);
            parseerr = 1;
        }

        if (parseerr) {
            if (dirstring) {
                free(dirstring);
                dirstring = NULL;
            }
            if (encapstring) {
                free(encapstring);
                encapstring = NULL;
            }
            goto sinkerr;
        }

        if (dirstring) {
            newsink->direction = map_etsi_direction_string(dirstring);
            free(dirstring);
            dirstring = NULL;
        }
        if (encapstring) {
            newsink->encapfmt = map_udp_encap_format_string(encapstring);
            free(encapstring);
            encapstring = NULL;
        }

        snprintf(keybuf, 1024, "%s,%s,%s", newsink->collectorid,
                newsink->listenaddr, newsink->listenport);
        newsink->key = strdup(keybuf);


        HASH_FIND(hh, ipint->udp_sinks, newsink->key, strlen(newsink->key),
                existing);
        if (existing == NULL) {
            HASH_ADD_KEYPTR(hh, ipint->udp_sinks, newsink->key,
                    strlen(newsink->key), newsink);
        } else {
            clean_intercept_udp_sink(newsink);
            free(newsink);
        }
    }
    return 0;

sinkerr:
    // free newsink if exists
    if (newsink) {
        clean_intercept_udp_sink(newsink);
        free(newsink);
    }
    return -1;
}

static int parse_ipintercept_cc_exclude_groups(ipintercept_t *ipint,
        struct json_object *groups, update_con_info_t *cinfo,
        prov_intercept_conf_t *state) {
    size_t i;
    size_t count;

    if (!json_object_is_type(groups, json_type_array)) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>cc_exclude_groups for an IP intercept must be an array of strings. %s",
                update_failure_page_start, update_failure_page_end);
        return -1;
    }

    count = json_object_array_length(groups);
    if (count > MAX_PERINTERCEPT_CCEXCLUDES) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>An IP intercept may specify no more than %d cc_exclude_groups. %s",
                update_failure_page_start, MAX_PERINTERCEPT_CCEXCLUDES, update_failure_page_end);
        return -1;
    }

    for (i = 0; i < count; i++) {
        struct json_object *entry = json_object_array_get_idx(groups, i);
        const char *name;
        size_t j;
        ipcc_prefix_filter_t *found;

        if (!json_object_is_type(entry, json_type_string)) {
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>Each cc_exclude_groups entry must be a string. %s",
                    update_failure_page_start, update_failure_page_end);
            return -1;
        }
        name = json_object_get_string(entry);
        if (name == NULL || name[0] == '\0') {
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>cc_exclude_groups contains an empty or duplicate group name. %s",
                    update_failure_page_start, update_failure_page_end);
            return -1;
        }

        HASH_FIND(hh, state->ipcc_filters, name, strlen(name), found);
        if (!found) {
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>IPCC prefix filter group '%s' is not declared on this provisioner. %s",
                    update_failure_page_start, name, update_failure_page_end);
            return -1;
        }

        if (add_ipintercept_cc_exclude_group_name(ipint, (char *)name) < 0) {
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>Error while attaching IPCC prefix filter group '%s'. %s",
                    update_failure_page_start, name, update_failure_page_end);
            return -1;
        }


        for (j = 0; j < found->pfx_count; j++) {
            if (add_ipintercept_cc_exclude_cidr(ipint, found->pfx_cidrs[j]) < 0) {
                snprintf(cinfo->answerstring, 4096,
                        "%s <p>Error while attaching IPCC prefix filter group '%s,%s'. %s",
                        update_failure_page_start, name, found->pfx_cidrs[j],
                        update_failure_page_end);
                return -1;
            }
        }
    }
    return 0;
}

static int parse_ipintercept_staticips(ipintercept_t *ipint,
        struct json_object *jsonips, update_con_info_t *cinfo) {

    static_ipranges_t *newr = NULL;
    static_ipranges_t *existing = NULL;
    struct json_object *jobj;
    struct json_object *iprange, *sessionid;
    char *rangestr = NULL;
    int parseerr = 0;

    size_t i;

    if (json_object_get_type(jsonips) != json_type_array) {
        logger(LOG_INFO, "OpenLI update socket: 'staticips' for an IP intercept must be expressed as a JSON array");
        snprintf(cinfo->answerstring, 4096, "%s <p>The 'staticips' members for an IP intercept must be expressed as a JSON array. %s",
                update_failure_page_start, update_failure_page_end);
        goto staticerr;
    }

    for (i = 0; i < (size_t)json_object_array_length(jsonips); i++) {
        jobj = json_object_array_get_idx(jsonips, i);

        json_object_object_get_ex(jobj, "iprange", &(iprange));
        json_object_object_get_ex(jobj, "sessionid", &(sessionid));

        newr = (static_ipranges_t *)malloc(sizeof(static_ipranges_t));
        newr->rangestr = NULL;
        newr->liid = NULL;
        newr->authcc = NULL;
        newr->awaitingconfirm = 1;
        newr->cin = 1;

        EXTRACT_JSON_STRING_PARAM("iprange", "IP intercept static IP", iprange,
                rangestr, &parseerr, true);
        EXTRACT_JSON_INT_PARAM("sessionid", "IP intercept static IP", sessionid,
                newr->cin, &parseerr, 1, 0xFFFFFFFF, false);

        if (parseerr) {
            if (rangestr) {
                free(rangestr);
            }
            goto staticerr;
        }

        newr->rangestr = parse_iprange_string(rangestr);
        if (!newr->rangestr) {
            snprintf(cinfo->answerstring, 4096, "%s <p>'%s' is not a valid prefix or IP address... <%s>", update_failure_page_start, rangestr,
                    update_failure_page_end);
            if (rangestr) {
                free(rangestr);
            }
            goto staticerr;
        }

        if (newr->cin >= (uint32_t)(pow(2,31))) {
            logger(LOG_INFO,
                    "OpenLI: CIN %u for static IP range %s is too large.",
                    newr->cin, rangestr);
            newr->cin = newr->cin % (uint32_t)(pow(2, 31));
            logger(LOG_INFO, "OpenLI: replaced CIN with %u.",
                    newr->cin);
        }
        free(rangestr);

        HASH_FIND(hh, ipint->statics, newr->rangestr, strlen(newr->rangestr),
                existing);
        if (!existing) {
            HASH_ADD_KEYPTR(hh, ipint->statics, newr->rangestr,
                    strlen(newr->rangestr), newr);
        } else {
            free(newr->rangestr);
            free(newr);
        }
    }

    return 0;

staticerr:
    if (newr) {
        if (newr->rangestr) {
            free(newr->rangestr);
        }
        free(newr);
    }
    return -1;

}

int set_agency_properties(provision_state_t *state, intercept_common_t *common,
        update_con_info_t *cinfo) {

    prov_agency_t *lea = NULL;
    if (common->targetagency == NULL) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Intercept %s does not have a valid destination agency %s",
                update_failure_page_start, common->liid,
                update_failure_page_end);
        return -1;
    }

    if (strcmp(common->targetagency, "pcapdisk") == 0) {
        return 0;
    }

    HASH_FIND(hh, state->interceptconf.leas, common->targetagency,
            strlen(common->targetagency), lea);
    if (!lea || !lea->ag) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>The agency for intercept %s (%s) is not recognised by the provisioner %s",
                update_failure_page_start, common->liid, common->targetagency,
                update_failure_page_end);
        return -1;
    }

    if (lea->ag->operatorid) {
        common->operatorid = strdup(lea->ag->operatorid);
    } else {
        common->operatorid = NULL;
    }

    common->time_fmt = lea->ag->digest.time_fmt;
    return 1;
}

int add_new_emailintercept(update_con_info_t *cinfo, provision_state_t *state) {
    struct json_intercept emailjson;
    struct json_tokener *tknr;
    struct json_object *parsed = NULL;
    emailintercept_t *found = NULL;
    emailintercept_t *mailint = NULL;
    int r;
    int parseerr = 0;
    char *target_info;
    char *delivcompressstring = NULL;
    prov_intercept_data_t *timers = NULL;

    INIT_JSON_INTERCEPT_PARSING
    extract_intercept_json_objects(&emailjson, parsed);

    mailint = calloc(1, sizeof(emailintercept_t));
    /* XXX does internalid still matter? if not, let's remove it */
    mailint->awaitingconfirm = 1;
    mailint->targets = NULL;

    if (parse_intercept_common_json(&emailjson, &(mailint->common),
            "Email intercept", cinfo, true, state->epoll_fd) < 0) {
        goto cepterr;
    }

    if (set_agency_properties(state, &(mailint->common), cinfo) < 0) {
        goto cepterr;
    }

    if (mailint->common.xid_count > 0 &&
            check_for_duplicate_xids(&(state->interceptconf),
            mailint->common.xid_count, mailint->common.xids,
            mailint->common.liid) < 0) {
        /* Bad XIDs were introduced with this intercept -- reject the
         * request
         */
        snprintf(cinfo->answerstring, 4096,
                "%s <p>LIID %s is using a XID that is already in use by another intercept. %s",
                update_failure_page_start,
                mailint->common.liid,
                update_failure_page_end);
        goto cepterr;
    }

    timers = (prov_intercept_data_t *)(mailint->common.local);
    timers->intercept_type = OPENLI_INTERCEPT_TYPE_EMAIL;
    timers->intercept_ref = (void *)mailint;

    EXTRACT_JSON_STRING_PARAM("delivercompressed", "email intercept",
            emailjson.delivercompressed, delivcompressstring, &parseerr, false);

    if (delivcompressstring) {
        mailint->delivercompressed = map_email_decompress_option_string(
                delivcompressstring);
        free(delivcompressstring);
    } else {
        mailint->delivercompressed = OPENLI_EMAILINT_DELIVER_COMPRESSED_DEFAULT;
    }

    r = 0;
    if (emailjson.emailtargets != NULL) {
        if ((r = parse_emailintercept_targets(mailint,
                emailjson.emailtargets, cinfo)) < 0) {
            goto cepterr;
        }
    }

    if (r == 0) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>Email intercept %s has been specified without valid target addresses. %s",
                update_failure_page_start, mailint->common.liid,
                update_failure_page_end);
        goto cepterr;
    }

    HASH_FIND(hh_liid, state->interceptconf.emailintercepts,
            mailint->common.liid_key, mailint->common.liid_key_len, found);

    if (found) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>LIID %s already exists as an Email intercept for authCC %s, please use PUT method if you wish to modify it. %s",
                update_failure_page_start,
                mailint->common.liid, mailint->common.authcc,
                update_failure_page_end);
        goto cepterr;
    }

    HASH_ADD_KEYPTR(hh_liid, state->interceptconf.emailintercepts,
            mailint->common.liid_key, mailint->common.liid_key_len, mailint);


    new_intercept_liidmapping(state, &(mailint->common));

    if (announce_single_intercept(state, (void *)mailint,
            push_emailintercept_onto_net_buffer) < 0) {
        logger(LOG_INFO,
                "OpenLI provisioner: unable to announce new Email intercept %s to collectors.",
                mailint->common.liid);
    }

    if (announce_all_email_targets(state, mailint) < 0) {
        logger(LOG_INFO,
                "OpenLI provisioner: unable to announce targets for new Email intercept %s to collectors.",
                mailint->common.liid);
    }

    target_info = list_email_targets(mailint, 256);
    if (announce_hi1_notification_to_mediators(state, &(mailint->common),
            target_info, HI1_LI_ACTIVATED) < 0) {
        logger(LOG_INFO,
                "OpenLI provisioner: unable to send HI1 notification for new Email intercept %s to mediators.",
                mailint->common.liid);
    }
    if (target_info) {
        free(target_info);
    }

    mailint->awaitingconfirm = 0;
    logger(LOG_INFO,
            "OpenLI provisioner: added new Email intercept %s via update socket.",
            mailint->common.liid);

    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return 0;

cepterr:
    if (mailint) {
        if (mailint->common.local) {
            free(mailint->common.local);
        }
        free_single_emailintercept(mailint);
    }
    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return -1;
}

int add_new_voipintercept(update_con_info_t *cinfo, provision_state_t *state) {
    struct json_intercept voipjson;
    struct json_tokener *tknr;
    struct json_object *parsed = NULL;
    voipintercept_t *found = NULL;
    voipintercept_t *vint = NULL;
    int r;
    char *target_info;
    prov_intercept_data_t *timers = NULL;

    INIT_JSON_INTERCEPT_PARSING
    extract_intercept_json_objects(&voipjson, parsed);

    vint = calloc(1, sizeof(voipintercept_t));
    /* XXX does internalid still matter? if not, let's remove it */
    vint->awaitingconfirm = 1;
    vint->active = 1;
    vint->targets = libtrace_list_init(sizeof(openli_sip_identity_t *));

    /* XXX potential data race here if we're reloading core provisioner
     * config at the same time, consider adding a mutex */
    if (state->ignorertpcomfort == 1) {
        vint->options |= (1UL << OPENLI_VOIPINT_OPTION_IGNORE_COMFORT);
    }

    if (parse_intercept_common_json(&voipjson, &(vint->common),
            "VOIP intercept", cinfo, true, state->epoll_fd) < 0) {
        goto cepterr;
    }

    if (set_agency_properties(state, &(vint->common), cinfo) < 0) {
        goto cepterr;
    }

    if (vint->common.xid_count > 0 &&
            check_for_duplicate_xids(&(state->interceptconf),
            vint->common.xid_count, vint->common.xids,
            vint->common.liid) < 0) {
        /* Bad XIDs were introduced with this intercept -- reject the
         * request.
         */
        snprintf(cinfo->answerstring, 4096,
                "%s <p>LIID %s is using a XID that is already in use by another intercept. %s",
                update_failure_page_start,
                vint->common.liid,
                update_failure_page_end);
        goto cepterr;
    }

    timers = (prov_intercept_data_t *)(vint->common.local);
    timers->intercept_type = OPENLI_INTERCEPT_TYPE_VOIP;
    timers->intercept_ref = (void *)vint;

    r = 0;
    if (voipjson.siptargets != NULL) {
        if ((r = parse_voipintercept_siptargets(vint,
                voipjson.siptargets, cinfo)) < 0) {
            goto cepterr;
        }
    }

    if (r == 0 && vint->common.xid_count == 0) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>VOIP intercept %s has been specified without valid SIP targets or XIDs. %s",
                update_failure_page_start, vint->common.liid,
                update_failure_page_end);
        goto cepterr;
    }

    HASH_FIND(hh_liid, state->interceptconf.voipintercepts,
            vint->common.liid_key, vint->common.liid_key_len, found);

    if (found) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>LIID %s already exists as an VOIP intercept for authCC %s, please use PUT method if you wish to modify it. %s",
                update_failure_page_start,
                vint->common.liid, vint->common.authcc,
                update_failure_page_end);
        goto cepterr;
    }

    HASH_ADD_KEYPTR(hh_liid, state->interceptconf.voipintercepts,
            vint->common.liid_key, vint->common.liid_key_len, vint);

    new_intercept_liidmapping(state, &(vint->common));

    if (announce_single_intercept(state, (void *)vint,
            push_voipintercept_onto_net_buffer) < 0) {
        logger(LOG_INFO,
                "OpenLI provisioner: unable to announce new VOIP intercept %s to collectors.",
                vint->common.liid);
    }

    if (announce_all_sip_targets(state, vint) < 0) {
        logger(LOG_INFO,
                "OpenLI provisioner: unable to announce targets for new VOIP intercept %s to collectors.",
                vint->common.liid);
    }

    target_info = list_sip_targets(vint, 256);
    if (announce_hi1_notification_to_mediators(state, &(vint->common),
            target_info, HI1_LI_ACTIVATED) < 0) {
        logger(LOG_INFO,
                "OpenLI provisioner: unable to send HI1 notification for new VOIP intercept %s to mediators.",
                vint->common.liid);
    }
    if (target_info) {
        free(target_info);
    }

    vint->awaitingconfirm = 0;
    logger(LOG_INFO,
            "OpenLI provisioner: added new VOIP intercept %s via update socket.",
            vint->common.liid);

    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return 0;

cepterr:
    if (vint) {
        if (vint->common.local) {
            free(vint->common.local);
        }
        free_single_voipintercept(vint);
    }
    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return -1;
}

int add_new_ipintercept(update_con_info_t *cinfo, provision_state_t *state) {
    struct json_intercept ipjson;
    struct json_tokener *tknr;
    struct json_object *parsed = NULL;
    ipintercept_t *found = NULL;
    int parseerr = 0;
    char *accessstring = NULL;
    char *mobileidentstring = NULL;
    char *radiusidentstring = NULL;
    ipintercept_t *ipint = NULL;
    prov_intercept_data_t *timers = NULL;

    INIT_JSON_INTERCEPT_PARSING
    extract_intercept_json_objects(&ipjson, parsed);

    ipint = calloc(1, sizeof(ipintercept_t));
    ipint->awaitingconfirm = 1;
    ipint->vendmirrorid = OPENLI_VENDOR_MIRROR_NONE;
    ipint->udp_sinks = NULL;
    ipint->accesstype = INTERNET_ACCESS_TYPE_UNDEFINED;
    ipint->mobileident = OPENLI_MOBILE_IDENTIFIER_NOT_SPECIFIED;
    ipint->options = 0;

    if (parse_intercept_common_json(&ipjson, &(ipint->common),
            "IP intercept", cinfo, true, state->epoll_fd) < 0) {
        goto cepterr;
    }
    if (set_agency_properties(state, &(ipint->common), cinfo) < 0) {
        goto cepterr;
    }

    if (ipint->common.xid_count > 0 &&
            check_for_duplicate_xids(&(state->interceptconf),
            ipint->common.xid_count, ipint->common.xids,
            ipint->common.liid) < 0) {
        /* Bad XIDs were introduced with this intercept -- reject the
         * request.
         */
        snprintf(cinfo->answerstring, 4096,
                "%s <p>LIID %s is using a XID that is already in use by another intercept. %s",
                update_failure_page_start,
                ipint->common.liid,
                update_failure_page_end);
        goto cepterr;
    }

    timers = (prov_intercept_data_t *)(ipint->common.local);
    timers->intercept_type = OPENLI_INTERCEPT_TYPE_IP;
    timers->intercept_ref = (void *)ipint;

    EXTRACT_JSON_INT_PARAM("vendmirrorid", "IP intercept", ipjson.vendmirrorid,
            ipint->vendmirrorid, &parseerr, 0, 0xFFFFFFFF, false);
    EXTRACT_JSON_STRING_PARAM("user", "IP intercept", ipjson.user,
            ipint->username, &parseerr, true);
    EXTRACT_JSON_STRING_PARAM("accesstype", "IP intercept", ipjson.accesstype,
            accessstring, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("radiusident", "IP intercept", ipjson.radiusident,
            radiusidentstring, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("mobileident", "IP intercept", ipjson.mobileident,
            mobileidentstring, &parseerr, false);

    if (parseerr) {
        goto cepterr;
    }

    if (ipjson.cc_exclude_groups != NULL &&
            parse_ipintercept_cc_exclude_groups(ipint,
                    ipjson.cc_exclude_groups, cinfo, &(state->interceptconf)) < 0) {
        goto cepterr;
    }

    if (ipjson.staticips != NULL) {
        if (parse_ipintercept_staticips(ipint, ipjson.staticips, cinfo) < 0) {
            goto cepterr;
        }
    }

    if (ipjson.udpsinks != NULL) {
        if (parse_ipintercept_udpsinks(ipint, ipjson.udpsinks, cinfo)
                < 0) {
            goto cepterr;
        }
    }

    ipint->common.liid_len = strlen(ipint->common.liid);
    ipint->common.authcc_len = strlen(ipint->common.authcc);
    ipint->common.delivcc_len = strlen(ipint->common.delivcc);
    ipint->username_len = strlen(ipint->username);

    if (accessstring) {
        ipint->accesstype = map_access_type_string(accessstring);
        free(accessstring);
        accessstring = NULL;
    }

    if (radiusidentstring) {
        ipint->options = map_radius_ident_string(radiusidentstring);
        free(radiusidentstring);
        radiusidentstring = NULL;
    } else {
        ipint->options = (1 << OPENLI_IPINT_OPTION_RADIUS_IDENT_CSID) |
                (1 << OPENLI_IPINT_OPTION_RADIUS_IDENT_USER);
    }

    if (ipint->accesstype != INTERNET_ACCESS_TYPE_MOBILE) {
        ipint->mobileident = OPENLI_MOBILE_IDENTIFIER_NOT_SPECIFIED;
    } else {
        ipint->mobileident = map_mobile_ident_string(mobileidentstring);
    }
    if (mobileidentstring) {
        free(mobileidentstring);
        mobileidentstring = NULL;
    }

    HASH_FIND(hh_liid, state->interceptconf.ipintercepts,
            ipint->common.liid_key, ipint->common.liid_key_len, found);

    if (found) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>LIID %s already exists as an IP intercept for authCC %s, please use PUT method if you wish to modify it. %s",
                update_failure_page_start,
                ipint->common.liid, ipint->common.authcc,
                update_failure_page_end);
        goto cepterr;
    }

    HASH_ADD_KEYPTR(hh_liid, state->interceptconf.ipintercepts,
            ipint->common.liid_key, ipint->common.liid_key_len, ipint);

    new_intercept_liidmapping(state, &(ipint->common));

    if (announce_single_intercept(state, (void *)ipint,
            push_ipintercept_onto_net_buffer) < 0) {
        logger(LOG_INFO,
                "OpenLI provisioner: unable to announce new IP intercept %s to collectors.",
                ipint->common.liid);
    }

    if (announce_hi1_notification_to_mediators(state, &(ipint->common),
            ipint->username, HI1_LI_ACTIVATED) < 0) {
        logger(LOG_INFO,
                "OpenLI provisioner: unable to send HI1 notification for new VOIP intercept %s to mediators.",
                ipint->common.liid);
    }

    ipint->awaitingconfirm = 0;
    logger(LOG_INFO,
            "OpenLI provisioner: added new IP intercept %s via update socket.",
            ipint->common.liid);

    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return 0;

cepterr:
    if (ipint) {
        if (ipint->common.local) {
            free(ipint->common.local);
        }
        free_single_ipintercept(ipint);
    }
    if (accessstring) {
        free(accessstring);
    }
    if (radiusidentstring) {
        free(radiusidentstring);
    }
    if (mobileidentstring) {
        free(mobileidentstring);
    }
    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return -1;
}

int modify_mediator_configuration(update_con_info_t *cinfo,
        provision_state_t *state) {

    struct json_tokener *tknr;
    struct json_object *parsed = NULL, *cfgobj = NULL;
    struct json_component_options optsjson;
    prov_mediator_t *thismed;
    int ret = 0;
    uint32_t medid;
    char *jsonconfig = NULL;
    char *mergedjson = NULL;
    int parseerr = 0;
    const char *failkey = NULL;

    tknr = json_tokener_new();
    parsed = json_tokener_parse_ex(tknr, cinfo->jsonbuffer, cinfo->jsonlen);
    if (parsed == NULL) {
        logger(LOG_INFO,
                "OpenLI: unable to parse JSON received over update socket: %s",
                json_tokener_error_desc(json_tokener_get_error(tknr)));
        snprintf(cinfo->answerstring, 4096,
                "%s <p>OpenLI provisioner was unable to parse JSON received over update socket: %s. %s",
                update_failure_page_start,
                json_tokener_error_desc(json_tokener_get_error(tknr)),
                update_failure_page_end);
        ret = -1;
        goto endjsonparse;
    }

    extract_component_options_json_objects(&optsjson, parsed);
    EXTRACT_JSON_INT_PARAM("name", "mediator ID",
            optsjson.name, medid, &parseerr, 0, 1000000, true);

    if (parseerr) {
        goto endjsonparse;
    }
    HASH_FIND(hh, state->mediators, &(medid), sizeof(medid), thismed);
    if (thismed == NULL) {
        known_client_t *kc = fetch_single_mediator_client(state, medid);

        if (kc == NULL) {
            logger(LOG_INFO,
                    "OpenLI: received mediator configuration update for a mediator we know nothing about: %u", medid);
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>Cannot update configuration for unknown mediator: %u. %s",
                    update_failure_page_start, medid,
                    update_failure_page_end);
        } else {
            logger(LOG_INFO,
                    "OpenLI: received mediator configuration update for mediator %u, but the mediator is not currently connected", medid);
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>Cannot update configuration for disconnected mediator: %u. %s",
                    update_failure_page_start, medid,
                    update_failure_page_end);
            free_known_client(kc, 1);
        }

        ret = -1;
        goto endjsonparse;
    }

    if (json_object_object_get_ex(parsed, "configuration", &cfgobj) &&
            json_object_is_type(cfgobj, json_type_object)) {
        if (!check_jsonconfig_keys_authorized(cfgobj, mediator_restricted_keys,
                cinfo->authcaps, &failkey)) {
            logger(LOG_INFO,
                    "OpenLI: user '%s' attempted to modify restricted parameter '%s' on mediator %u but did not have permissions to do so",
                    cinfo->authuser ? cinfo->authuser : "unknown", failkey,
                    medid);
            cinfo->answercode = MHD_HTTP_FORBIDDEN;
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>Modification of parameter '%s' on a mediator requires elevated privileges. %s",
                    update_failure_page_start, failkey,
                    update_failure_page_end);
            ret = -1;
            goto endjsonparse;
        }
        EXTRACT_JSON_STRING_PARAM("configuration", "config JSON",
                optsjson.config, jsonconfig, &parseerr, true);

        if (parseerr) {
            goto endjsonparse;
        }
        if (announce_configuration_update_to_mediator(state, thismed,
                jsonconfig) < 0) {
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>Failed to update configuration for mediator: %u. %s",
                    update_failure_page_start, medid,
                    update_failure_page_end);
            ret = -1;
        } else {
            mergedjson = merge_json_objects(thismed->jsonconfig, jsonconfig);
            if (thismed->jsonconfig) {
                free(thismed->jsonconfig);
            }
            thismed->jsonconfig = mergedjson;
            update_mediator_client_row(state, thismed);
        }
    } else {
        cinfo->answercode = MHD_HTTP_BAD_REQUEST;
        snprintf(cinfo->answerstring, 4096,
                "%s <p>PUT was sent to the mediators/ endpoint but the 'configuration' field is either absent or malformed. %s",
                update_failure_page_start, update_failure_page_end);
        ret = -1;
    }

endjsonparse:
    if (parsed) {
        json_object_put(parsed);
    }
    if (jsonconfig) {
        free(jsonconfig);
    }
    json_tokener_free(tknr);
    return ret;
}

int modify_collector_configuration(update_con_info_t *cinfo,
        provision_state_t *state) {

    struct json_tokener *tknr;
    struct json_object *parsed = NULL, *cfgobj = NULL;
    const char *failkey = NULL;
    struct json_component_options optsjson;
    prov_collector_t *thiscol;
    int ret = 0;
    char *uuid = NULL;
    char *jsonconfig = NULL;
    char *mergedjson = NULL;
    int parseerr = 0;

    tknr = json_tokener_new();
    parsed = json_tokener_parse_ex(tknr, cinfo->jsonbuffer, cinfo->jsonlen);
    if (parsed == NULL) {
        logger(LOG_INFO,
                "OpenLI: unable to parse JSON received over update socket: %s",
                json_tokener_error_desc(json_tokener_get_error(tknr)));
        snprintf(cinfo->answerstring, 4096,
                "%s <p>OpenLI provisioner was unable to parse JSON received over update socket: %s. %s",
                update_failure_page_start,
                json_tokener_error_desc(json_tokener_get_error(tknr)),
                update_failure_page_end);
        ret = -1;
        goto endjsonparse;
    }

    extract_component_options_json_objects(&optsjson, parsed);
    EXTRACT_JSON_STRING_PARAM("name", "collector identifier",
            optsjson.name, uuid, &parseerr, true);

    if (parseerr) {
        goto endjsonparse;
    }
    HASH_FIND(hh, state->collectors, uuid, strlen(uuid), thiscol);
    if (thiscol == NULL) {
        known_client_t *kc = fetch_single_collector_client(state, uuid);
        if (kc == NULL) {
            logger(LOG_INFO,
                    "OpenLI: received collector configuration update for a collector we know nothing about: %s", uuid);
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>Cannot update configuration for unknown collector: %s. %s",
                    update_failure_page_start, uuid,
                    update_failure_page_end);
        } else {

            logger(LOG_INFO,
                    "OpenLI: received collector configuration update for a collector that is not currently connected: %s", uuid);
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>Cannot update configuration for disconnected collector: %s. %s",
                    update_failure_page_start, uuid,
                    update_failure_page_end);
            free_known_client(kc, 1);
        }
        ret = -1;
        goto endjsonparse;
    }

    if (json_object_object_get_ex(parsed, "configuration", &cfgobj) &&
            json_object_is_type(cfgobj, json_type_object)) {
        if (!check_jsonconfig_keys_authorized(cfgobj, collector_restricted_keys,
                cinfo->authcaps, &failkey)) {
            logger(LOG_INFO,
                    "OpenLI: user '%s' attempted to modify restricted parameter '%s' on collector %s but did not have permissions to do so",
                    cinfo->authuser ? cinfo->authuser : "unknown", failkey,
                    uuid);
            cinfo->answercode = MHD_HTTP_FORBIDDEN;
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>Modification of parameter '%s' on a collector requires elevated privileges. %s",
                    update_failure_page_start, failkey,
                    update_failure_page_end);
            ret = -1;
            goto endjsonparse;
        }

        if (check_jsonconfig_keys_restart_required(cfgobj,
                collector_restart_required_keys, &failkey)) {
            if (!check_confirm_restart_flag(parsed, cfgobj)) {
                cinfo->answercode = MHD_HTTP_CONFLICT;
                snprintf(cinfo->answerstring, 4096,
                        "%s <p>Modifying '%s' will induce a collector restart and will disrupt packet capture. Resubmit request with 'confirm_restart': true to proceed with this operation. %s",
                        update_failure_page_start,
                        failkey, update_failure_page_end);
                ret = -1;
                goto endjsonparse;
            }
        }

        EXTRACT_JSON_STRING_PARAM("configuration", "config JSON",
                optsjson.config, jsonconfig, &parseerr, true);

        if (parseerr) {
            goto endjsonparse;
        }
        if (announce_configuration_update_to_collector(state, thiscol,
                jsonconfig) < 0) {
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>Failed to update configuration for collector: %s. %s",
                    update_failure_page_start, uuid,
                    update_failure_page_end);
            ret = -1;
        } else {
            mergedjson = merge_json_objects(thiscol->jsonconfig, jsonconfig);
            if (thiscol->jsonconfig) {
                free(thiscol->jsonconfig);
            }
            thiscol->jsonconfig = mergedjson;
            update_collector_client_row(state, thiscol);
        }
    } else {
        cinfo->answercode = MHD_HTTP_BAD_REQUEST;
        snprintf(cinfo->answerstring, 4096,
                "%s <p>PUT was sent to the collectors/ endpoint but the 'configuration' field is either absent or malformed. %s",
                update_failure_page_start, update_failure_page_end);
        ret = -1;
    }

endjsonparse:
    if (parsed) {
        json_object_put(parsed);
    }
    if (jsonconfig) {
        free(jsonconfig);
    }
    if (uuid) {
        free(uuid);
    }
    json_tokener_free(tknr);
    return ret;

}

int modify_provisioner_options(update_con_info_t *cinfo,
        provision_state_t *state) {

    struct json_prov_options optsjson;
    struct json_tokener *tknr;
    struct json_object *parsed = NULL;
    char *delivcompressstring = NULL;
    int ret = 0;
    int parseerr = 0;

    tknr = json_tokener_new();
    parsed = json_tokener_parse_ex(tknr, cinfo->jsonbuffer, cinfo->jsonlen);
    if (parsed == NULL) {
        logger(LOG_INFO,
                "OpenLI: unable to parse JSON received over update socket: %s",
                json_tokener_error_desc(json_tokener_get_error(tknr)));
        snprintf(cinfo->answerstring, 4096,
                "%s <p>OpenLI provisioner was unable to parse JSON received over update socket: %s. %s",
                update_failure_page_start,
                json_tokener_error_desc(json_tokener_get_error(tknr)),
                update_failure_page_end);
        ret = -1;
    } else {
        extract_provisioner_options_json_objects(&optsjson, parsed);
        EXTRACT_JSON_STRING_PARAM("email-defaultdelivercompressed",
                "provisioner options",
                optsjson.defaultemailcompress, delivcompressstring,
                &parseerr, false);

        if (delivcompressstring) {
            uint8_t newdefault = map_email_decompress_option_string(
                    delivcompressstring);

            if (!(cinfo->authcaps & OPENLI_PROV_CAP_INTERCEPTS)) {
                snprintf(cinfo->answerstring, 4096,
                        "%s <p>User '%s' does not have permission to modify email-defaultemailcompressed configuration. %s",
                        update_failure_page_start,
                        cinfo->authuser ? cinfo->authuser : "unknown",
                        update_failure_page_end);
                cinfo->answercode = MHD_HTTP_FORBIDDEN;
                ret = -1;
                goto endprovopt;
            }

            if (newdefault == OPENLI_EMAILINT_DELIVER_COMPRESSED_NOT_SET ||
                    newdefault == OPENLI_EMAILINT_DELIVER_COMPRESSED_DEFAULT) {
                snprintf(cinfo->answerstring, 4096,
                        "%s <p>Invalid value provided for 'email-defaultemailcompressed' option: %s. %s",
                        update_failure_page_start,
                        delivcompressstring,
                        update_failure_page_end);
                ret = -1;
                goto endprovopt;
            } else {
                state->interceptconf.default_email_deliver_compress =
                        newdefault;
                if (announce_latest_default_email_decompress(state) < 0) {
                    logger(LOG_INFO,
                            "OpenLI provisioner: unable to announce default email compression handling after REST API update");
                }

            }
            free(delivcompressstring);
        }

        if (optsjson.rmqenabled) {
            uint8_t newrmq = 255;

            if (!(cinfo->authcaps & OPENLI_PROV_CAP_ORCHESTRATION)) {
                snprintf(cinfo->answerstring, 4096,
                        "%s <p>User '%s' does not have permission to modify RMQenabled settings. %s",
                        update_failure_page_start,
                        cinfo->authuser ? cinfo->authuser : "unknown",
                        update_failure_page_end);
                cinfo->answercode = MHD_HTTP_FORBIDDEN;
                ret = -1;
                goto endprovopt;
            }

            if (json_object_is_type(optsjson.rmqenabled, json_type_null)) {
                newrmq = 255;
            } else if (json_object_is_type(optsjson.rmqenabled,
                    json_type_boolean)) {
                newrmq = json_object_get_boolean(optsjson.rmqenabled) ? 1 : 0;
            }

            if (newrmq != state->interceptconf.rmq_enabled_collectors) {
                state->interceptconf.rmq_enabled_collectors = newrmq;
                if (announce_latest_rmq_enabled(state) < 0) {
                    logger(LOG_INFO,
                            "OpenLI provisioner: unable to announce RMQ enabled update to collectors after REST API update");
                }
            }
        }

    }

endprovopt:
    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return ret;
}

int modify_emailintercept(update_con_info_t *cinfo, provision_state_t *state) {

    struct json_intercept emailjson;
    struct json_tokener *tknr;
    struct json_object *parsed = NULL;
    emailintercept_t *found = NULL;
    emailintercept_t *mailint = NULL;
    int changedtargets = 0;
    email_target_t *tmp;
    char *target_info;
    char *delivcompressstring = NULL;

    char *liidstr = NULL, *parsedliid = NULL, *authccstr = NULL;
    int parseerr = 0, changed = 0, agencychanged = 0, timeschanged = 0;

    INIT_JSON_INTERCEPT_PARSING
    extract_intercept_json_objects(&emailjson, parsed);

    EXTRACT_JSON_STRING_PARAM("liid", "Email intercept", emailjson.liid,
            liidstr, &parseerr, true);

    if (!liidstr || parseerr) {
        goto cepterr;
    }

    if (STRING_EXPRESSED_IN_HEX(liidstr)) {
        parsedliid = liidstr + 2;
    } else {
        parsedliid = liidstr;
    }

    EXTRACT_JSON_STRING_PARAM("authcc", "Email intercept", emailjson.authcc,
            authccstr, &parseerr, false);
    if (authccstr) {
        char keybuf[2048];
        snprintf(keybuf, sizeof(keybuf), "%s-%s", authccstr, parsedliid);
        HASH_FIND(hh_liid, state->interceptconf.emailintercepts, keybuf,
                strlen(keybuf), found);
        free(authccstr);
        authccstr = NULL;
    } else {
        int ambiguous = 0;
        FIND_INTERCEPT_BY_ID(emailintercept_t,
                state->interceptconf.emailintercepts, parsedliid, found,
                ambiguous);
        if (ambiguous) {
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>%d Email intercepts exist with the LIID %s -- an 'authcc' must be provided to identify the intercept to modify. %s",
                    update_failure_page_start, ambiguous, parsedliid,
                    update_failure_page_end);
            free(liidstr);
            goto cepterr;
        }
    }

    if (!found) {
        json_object_put(parsed);
        json_tokener_free(tknr);
		if (liidstr) {
			free(liidstr);
		}
        return add_new_emailintercept(cinfo, state);
    }

    mailint = calloc(1, sizeof(emailintercept_t));
    mailint->awaitingconfirm = 1;
    mailint->common.liid = strdup(parsedliid);
    mailint->targets = NULL;

    free(liidstr);
    if (parse_intercept_common_json(&emailjson, &(mailint->common),
            "Email intercept", cinfo, false, state->epoll_fd) < 0) {
        goto cepterr;
    }

    if (mailint->common.targetagency == NULL && found->common.targetagency) {
        mailint->common.targetagency = strdup(found->common.targetagency);
    }
    if (set_agency_properties(state, &(mailint->common), cinfo) < 0) {
        goto cepterr;
    }

    if (mailint->common.xid_count > 0 &&
            check_for_duplicate_xids(&(state->interceptconf),
            mailint->common.xid_count, mailint->common.xids,
            mailint->common.liid) < 0) {
        /* Bad XIDs were introduced with this intercept -- reject the
         * request
         */
        snprintf(cinfo->answerstring, 4096,
                "%s <p>LIID %s is using a XID that is already in use by another intercept. %s",
                update_failure_page_start,
                mailint->common.liid,
                update_failure_page_end);
        goto cepterr;
    }

    if (update_intercept_common(&(mailint->common), &(found->common),
            &changed, &agencychanged, &timeschanged, state, cinfo) < 0) {
        goto cepterr;
    }

    EXTRACT_JSON_STRING_PARAM("delivercompressed", "email intercept",
            emailjson.delivercompressed, delivcompressstring, &parseerr, false);

    if (delivcompressstring) {
        mailint->delivercompressed = map_email_decompress_option_string(
                delivcompressstring);
        free(delivcompressstring);
    } else {
        mailint->delivercompressed = OPENLI_EMAILINT_DELIVER_COMPRESSED_NOT_SET;
    }

    if (emailjson.emailtargets != NULL) {

        if (parse_emailintercept_targets(mailint, emailjson.emailtargets,
                cinfo) < 0) {
            goto cepterr;
        }

        if ((changedtargets = compare_email_targets(state, found,
                mailint)) < 0) {
            goto cepterr;
        }
    }

    if (changedtargets) {
        tmp = found->targets;
        found->targets = mailint->targets;
        mailint->targets = tmp;
    }

    /* TODO: warn if user tries to change fields that we don't support
     * changing (e.g. mediator) ?
     *
     */

    if (mailint->delivercompressed != found->delivercompressed &&
            mailint->delivercompressed !=
                    OPENLI_EMAILINT_DELIVER_COMPRESSED_NOT_SET) {
        found->delivercompressed = mailint->delivercompressed;
        changed = 1;
    }

    if ((changed || timeschanged) && !agencychanged) {
        modify_existing_intercept_options(state, (void *)found,
                    OPENLI_PROTO_MODIFY_EMAILINTERCEPT);
    }

    if (changed || changedtargets || timeschanged || agencychanged) {
        target_info = list_email_targets(found, 256);
        if (agencychanged) {
            announce_hi1_notification_to_mediators(state, &(found->common),
                    target_info, HI1_LI_ACTIVATED);
        } else {
            announce_hi1_notification_to_mediators(state, &(found->common),
                    target_info, HI1_LI_MODIFIED);
        }
        if (timeschanged) {
            reset_intercept_timers(state, &(found->common),
                    target_info, cinfo->answerstring, 4096);
        }

        if (target_info) {
            free(target_info);
        }
    }

    logger(LOG_INFO,
            "OpenLI provisioner: updated Email intercept %s via update socket.",
            found->common.liid);

    if (mailint) {
        free_single_emailintercept(mailint);
    }
    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return 0;

cepterr:
    if (mailint) {
        free_single_emailintercept(mailint);
    }
    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return -1;
}

int modify_voipintercept(update_con_info_t *cinfo, provision_state_t *state) {

    struct json_intercept voipjson;
    struct json_tokener *tknr;
    struct json_object *parsed = NULL;
    voipintercept_t *found = NULL;
    voipintercept_t *vint = NULL;
    int changedtargets = 0;
    libtrace_list_t *tmp;

    char *liidstr = NULL, *target_info, *parsedliid = NULL;
    char *authccstr = NULL;
    int changed = 0, agencychanged = 0, parseerr = 0;
    int timeschanged = 0;

    INIT_JSON_INTERCEPT_PARSING
    extract_intercept_json_objects(&voipjson, parsed);

    EXTRACT_JSON_STRING_PARAM("liid", "VOIP intercept", voipjson.liid,
            liidstr, &parseerr, true);

    if (parseerr || liidstr == NULL) {
        goto cepterr;
    }

    if (STRING_EXPRESSED_IN_HEX(liidstr)) {
        parsedliid = liidstr + 2;
    } else {
        parsedliid = liidstr;
    }

    EXTRACT_JSON_STRING_PARAM("authcc", "VOIP intercept", voipjson.authcc,
            authccstr, &parseerr, false);
    if (authccstr) {
        char keybuf[2048];
        snprintf(keybuf, sizeof(keybuf), "%s-%s", authccstr, parsedliid);
        HASH_FIND(hh_liid, state->interceptconf.voipintercepts, keybuf,
                strlen(keybuf), found);
        free(authccstr);
        authccstr = NULL;
    } else {
        int ambiguous = 0;
        FIND_INTERCEPT_BY_ID(voipintercept_t,
                state->interceptconf.voipintercepts, parsedliid, found,
                ambiguous);
        if (ambiguous) {
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>%d VOIP intercepts exist with the LIID %s -- an 'authcc' must be provided to identify the intercept to modify. %s",
                    update_failure_page_start, ambiguous, parsedliid,
                    update_failure_page_end);
            free(liidstr);
            goto cepterr;
        }
    }

    if (!found) {
        json_object_put(parsed);
        json_tokener_free(tknr);
		if (liidstr) {
			free(liidstr);
		}
        return add_new_voipintercept(cinfo, state);
    }

    vint = calloc(1, sizeof(voipintercept_t));
    vint->awaitingconfirm = 1;
    vint->common.liid = strdup(parsedliid);
	vint->targets = libtrace_list_init(sizeof(openli_sip_identity_t *));

    free(liidstr);

    if (parse_intercept_common_json(&voipjson, &(vint->common),
            "VOIP intercept", cinfo, false, state->epoll_fd) < 0) {
        goto cepterr;
    }

    if (vint->common.targetagency == NULL && found->common.targetagency) {
        vint->common.targetagency = strdup(found->common.targetagency);
    }

    if (set_agency_properties(state, &(vint->common), cinfo) < 0) {
        goto cepterr;
    }

    if (vint->common.xid_count > 0 &&
            check_for_duplicate_xids(&(state->interceptconf),
            vint->common.xid_count, vint->common.xids,
            vint->common.liid) < 0) {
        /* Bad XIDs were introduced with this intercept -- reject the
         * request.
         */
        snprintf(cinfo->answerstring, 4096,
                "%s <p>LIID %s is using a XID that is already in use by another intercept. %s",
                update_failure_page_start,
                vint->common.liid,
                update_failure_page_end);
        goto cepterr;
    }

    if (update_intercept_common(&(vint->common), &(found->common),
            &changed, &agencychanged, &timeschanged, state, cinfo) < 0) {
        goto cepterr;
    }

    if (voipjson.siptargets != NULL) {

        if (parse_voipintercept_siptargets(vint, voipjson.siptargets,
                cinfo) < 0) {
            goto cepterr;
        }

        if ((changedtargets = compare_sip_targets(state, found, vint)) < 0) {
            goto cepterr;
        }
    }

    if (changedtargets) {
        tmp = found->targets;
        found->targets = vint->targets;
        vint->targets = tmp;
    }

    /* TODO: warn if user tries to change fields that we don't support
     * changing (e.g. mediator) ?
     *
     */

    if ((changed || timeschanged) && !agencychanged) {
        modify_existing_intercept_options(state, (void *)found,
                    OPENLI_PROTO_MODIFY_VOIPINTERCEPT);
    }

    if (changed || changedtargets || timeschanged || agencychanged) {
        target_info = list_sip_targets(found, 256);
        if (agencychanged) {
            announce_hi1_notification_to_mediators(state, &(found->common),
                    target_info, HI1_LI_ACTIVATED);
        } else {
            announce_hi1_notification_to_mediators(state, &(found->common),
                    target_info, HI1_LI_MODIFIED);
        }

        if (timeschanged) {
            reset_intercept_timers(state, &(found->common), target_info,
                    cinfo->answerstring, 4096);
        }

        if (target_info) {
            free(target_info);
        }
    }

    logger(LOG_INFO,
            "OpenLI provisioner: updated VOIP intercept %s via update socket.",
            found->common.liid);

    if (vint) {
        free_single_voipintercept(vint);
    }
    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return 0;

cepterr:
    if (vint) {
        free_single_voipintercept(vint);
    }
    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return -1;
}

int modify_ipintercept(update_con_info_t *cinfo, provision_state_t *state) {

    struct json_intercept ipjson;
    struct json_tokener *tknr;
    struct json_object *parsed = NULL;
    ipintercept_t *found = NULL;
    ipintercept_t *ipint = NULL;

    char *liidstr = NULL, *parsedliid = NULL;
    char *authccstr = NULL;
    char *accessstring = NULL;
    char *radiusidentstring = NULL;
    char *mobileidentstring = NULL;
    int parseerr = 0, changed = 0, agencychanged = 0;
    int timeschanged = 0;

    INIT_JSON_INTERCEPT_PARSING
    extract_intercept_json_objects(&ipjson, parsed);

    EXTRACT_JSON_STRING_PARAM("liid", "IP intercept", ipjson.liid,
            liidstr, &parseerr, true);

    if (parseerr || liidstr == NULL) {
        goto cepterr;
    }

    if (STRING_EXPRESSED_IN_HEX(liidstr)) {
        parsedliid = liidstr + 2;
    } else {
        parsedliid = liidstr;
    }

    EXTRACT_JSON_STRING_PARAM("authcc", "IP intercept", ipjson.authcc,
            authccstr, &parseerr, false);
    if (authccstr) {
        char keybuf[2048];
        snprintf(keybuf, sizeof(keybuf), "%s-%s", authccstr, parsedliid);
        HASH_FIND(hh_liid, state->interceptconf.ipintercepts, keybuf,
                strlen(keybuf), found);
        free(authccstr);
        authccstr = NULL;
    } else {
        int ambiguous = 0;
        FIND_INTERCEPT_BY_ID(ipintercept_t,
                state->interceptconf.ipintercepts, parsedliid, found,
                ambiguous);
        if (ambiguous) {
            snprintf(cinfo->answerstring, 4096,
                    "%s <p>%d IP intercepts exist with the LIID %s -- an 'authcc' must be provided to identify the intercept to modify. %s",
                    update_failure_page_start, ambiguous, parsedliid,
                    update_failure_page_end);
            free(liidstr);
            goto cepterr;
        }
    }

    if (!found) {
        json_object_put(parsed);
        json_tokener_free(tknr);
		if (liidstr) {
			free(liidstr);
		}
        return add_new_ipintercept(cinfo, state);
    }

    ipint = calloc(1, sizeof(ipintercept_t));
    ipint->awaitingconfirm = 1;
    ipint->vendmirrorid = OPENLI_VENDOR_MIRROR_NONE;
    ipint->udp_sinks = NULL;
    ipint->accesstype = INTERNET_ACCESS_TYPE_UNDEFINED;
    ipint->common.liid = strdup(parsedliid);
    free(liidstr);

    if (parse_intercept_common_json(&ipjson, &(ipint->common),
            "IP intercept", cinfo, false, state->epoll_fd) < 0) {
        goto cepterr;
    }

    if (ipjson.cc_exclude_groups != NULL &&
            parse_ipintercept_cc_exclude_groups(ipint,
                    ipjson.cc_exclude_groups, cinfo, &(state->interceptconf)) < 0) {
        goto cepterr;
    }

    /* Preserve optional common fields that were omitted from this partial
     * update. update_intercept_common() compares the parsed values directly,
     * so leaving integer fields at their calloc() default would otherwise
     * overwrite the active intercept with zero before later validation.
     */
    if (ipjson.agencyid == NULL) {
        ipint->common.targetagency =
                strdup(found->common.targetagency);
        if (ipint->common.targetagency == NULL) {
            goto cepterr;
        }
    }
    if (ipjson.mediator == NULL) {
        ipint->common.destid = found->common.destid;
    }
    if (ipjson.tomediate == NULL) {
        ipint->common.tomediate = found->common.tomediate;
    }

    if (ipint->common.targetagency == NULL && found->common.targetagency) {
        ipint->common.targetagency = strdup(found->common.targetagency);
    }
    if (set_agency_properties(state, &(ipint->common), cinfo) < 0) {
        goto cepterr;
    }

    if (ipint->common.xid_count > 0 &&
            check_for_duplicate_xids(&(state->interceptconf),
            ipint->common.xid_count, ipint->common.xids,
            ipint->common.liid) < 0) {
        /* Bad XIDs were introduced with this intercept -- reject the
         * request.
         */
        snprintf(cinfo->answerstring, 4096,
                "%s <p>LIID %s is using a XID that is already in use by another intercept. %s",
                update_failure_page_start,
                ipint->common.liid,
                update_failure_page_end);
        goto cepterr;
    }

    if (update_intercept_common(&(ipint->common), &(found->common),
            &changed, &agencychanged, &timeschanged, state, cinfo) < 0) {
        goto cepterr;
    }

    EXTRACT_JSON_STRING_PARAM("user", "IP intercept", ipjson.user,
            ipint->username, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("accesstype", "IP intercept", ipjson.accesstype,
            accessstring, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("radiusident", "IP intercept", ipjson.radiusident,
            radiusidentstring, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("mobileident", "IP intercept", ipjson.mobileident,
            mobileidentstring, &parseerr, false);
    EXTRACT_JSON_INT_PARAM("vendmirrorid", "IP intercept", ipjson.vendmirrorid,
            ipint->vendmirrorid, &parseerr, 0, 0xFFFFFFFE, false);

    if (parseerr) {
        goto cepterr;
    }

    if (ipjson.udpsinks != NULL) {
        intercept_udp_sink_t *sink, *tmp, *inmod;
        if (parse_ipintercept_udpsinks(ipint, ipjson.udpsinks, cinfo)
                < 0) {
            goto cepterr;
        }

        // compare with existing sink configuration
        HASH_ITER(hh, found->udp_sinks, sink, tmp) {
            HASH_FIND(hh, ipint->udp_sinks, sink->key, strlen(sink->key),
                    inmod);
            if (inmod) {
                uint8_t modrequired = 0;
                if (inmod->encapfmt != 0xff &&
                        inmod->encapfmt != sink->encapfmt) {
                    sink->encapfmt = inmod->encapfmt;
                    modrequired = 1;
                } else if (inmod->encapfmt == 0xff) {
                    inmod->encapfmt = sink->encapfmt;
                }
                if (inmod->direction != 0xff &&
                        inmod->direction != sink->direction) {
                    sink->direction = inmod->direction;
                    modrequired = 1;
                } else if (inmod->direction == 0xff) {
                    inmod->direction = sink->direction;
                }
                if (inmod->cin != 0xFFFFFFFF &&
                        inmod->cin != sink->cin) {
                    sink->cin = inmod->cin;
                    modrequired = 1;
                }
                MODIFY_STRING_MEMBER(inmod->sourcehost, sink->sourcehost,
                        &modrequired);
                MODIFY_STRING_MEMBER(inmod->sourceport, sink->sourceport,
                        &modrequired);
                if (modrequired) {
                    modify_intercept_udp_sink(state, &(ipint->common), sink);
                }
                inmod->awaitingconfirm = 0;
            } else {
                HASH_DELETE(hh, found->udp_sinks, sink);
                remove_intercept_udp_sink(state, &(ipint->common), sink);
                remove_udp_sink_mapping(state, ipint->common.liid,
                        sink->key);
                clean_intercept_udp_sink(sink);
                free(sink);
            }
        }

        HASH_ITER(hh, ipint->udp_sinks, sink, tmp) {
            if (sink->awaitingconfirm) {
                add_new_intercept_udp_sink(state, &(ipint->common), sink);
                if (add_udp_sink_mapping(state, ipint->common.liid,
                        sink->key) < 0) {
                    snprintf(cinfo->answerstring, 4096,
                            "%s <p>UDP Sink '%s' is already being used by another IP intercept (%s). Either choose another UDP Sink, or move the existing intercept to another available Sink. %s",
                            update_failure_page_start, sink->key,
                            ipint->common.liid, update_failure_page_end);
                    goto cepterr;
                }
                HASH_DELETE(hh, ipint->udp_sinks, sink);
                HASH_ADD_KEYPTR(hh, found->udp_sinks, sink->key,
                        strlen(sink->key), sink);
                sink->awaitingconfirm = 0;
            }
        }
    }

    if (ipjson.staticips != NULL) {
        static_ipranges_t *range, *tmp, *inmod;

        if (parse_ipintercept_staticips(ipint, ipjson.staticips, cinfo) < 0) {
            goto cepterr;
        }

        HASH_ITER(hh, found->statics, range, tmp) {
            HASH_FIND(hh, ipint->statics, range->rangestr,
                    strlen(range->rangestr), inmod);

            if (inmod) {
                /* Check if session ID has changed for some reason */
                if (inmod->cin != range->cin) {
                    range->cin = inmod->cin;
                    modify_existing_staticip_range(state, found, range);
                }
                inmod->awaitingconfirm = 0;
            } else {
                /* Withdrawn */
                HASH_DEL(found->statics, range);
                remove_existing_staticip_range(state, found, range);
                if (range->rangestr) {
                    free(range->rangestr);
                }
                free(range);
            }
        }

        HASH_ITER(hh, ipint->statics, range, tmp) {
            if (range->awaitingconfirm) {
                /* New range */
                add_new_staticip_range(state, found, range);
                range->awaitingconfirm = 0;
            }
        }

		tmp = found->statics;
		found->statics = ipint->statics;
		ipint->statics = tmp;
    }

    if (accessstring) {
        ipint->accesstype = map_access_type_string(accessstring);
    }

    if (radiusidentstring) {
        ipint->options = map_radius_ident_string(radiusidentstring);
    } else {
        ipint->options = found->options;
    }

    if (ipint->accesstype != INTERNET_ACCESS_TYPE_MOBILE) {
        ipint->mobileident = OPENLI_MOBILE_IDENTIFIER_NOT_SPECIFIED;
    } else {
        ipint->mobileident = map_mobile_ident_string(mobileidentstring);
    }
    /* TODO: warn if user tries to change fields that we don't support
     * changing (e.g. mediator) ?
     *
     */
    MODIFY_STRING_MEMBER(ipint->username, found->username, &changed);
    found->username_len = strlen(found->username);

    if (mobileidentstring && ipint->mobileident != found->mobileident) {
        changed = 1;
        found->mobileident = ipint->mobileident;
    }

    if (accessstring && ipint->accesstype != found->accesstype) {
        changed = 1;
        found->accesstype = ipint->accesstype;
    }

    if (ipint->options != found->options) {
        changed = 1;
        found->options = ipint->options;
    }

    if (ipint->vendmirrorid != OPENLI_VENDOR_MIRROR_NONE &&
            ipint->vendmirrorid != found->vendmirrorid) {
        changed = 1;
        found->vendmirrorid = ipint->vendmirrorid;
    }

    if (ipjson.cc_exclude_groups != NULL) {
        clear_ipintercept_cc_exclude_groups(found);
        found->cc_exclude_groups = ipint->cc_exclude_groups;
        found->cc_exclude_group_count = ipint->cc_exclude_group_count;
        ipint->cc_exclude_groups = NULL;
        ipint->cc_exclude_group_count = 0;
        found->cc_exclude_cidrs = ipint->cc_exclude_cidrs;
        found->cc_exclude_count = ipint->cc_exclude_count;
        ipint->cc_exclude_cidrs = NULL;
        ipint->cc_exclude_count = 0;
        changed = 1;
    }

    if (agencychanged) {
        announce_hi1_notification_to_mediators(state, &(found->common),
                found->username, HI1_LI_ACTIVATED);
    }

    if (changed || timeschanged) {
        modify_existing_intercept_options(state, (void *)found,
                    OPENLI_PROTO_MODIFY_IPINTERCEPT);
        if (!agencychanged) {
            announce_hi1_notification_to_mediators(state, &(found->common),
                    found->username, HI1_LI_MODIFIED);
        }
        if (timeschanged) {
            reset_intercept_timers(state, &(found->common), found->username,
                    cinfo->answerstring, 4096);
        }
    }

    logger(LOG_INFO,
            "OpenLI provisioner: updated IP intercept %s via update socket.",
            found->common.liid);

    if (accessstring) {
    	free(accessstring);
    }
    if (radiusidentstring) {
        free(radiusidentstring);
    }
    if (mobileidentstring) {
        free(mobileidentstring);
    }

    if (ipint) {
        free_single_ipintercept(ipint);
    }
    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return 0;

cepterr:
    if (ipint) {
        free_single_ipintercept(ipint);
    }
    if (accessstring) {
        free(accessstring);
    }
    if (radiusidentstring) {
        free(radiusidentstring);
    }
    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return -1;
}

int add_new_agency(update_con_info_t *cinfo, provision_state_t *state) {

    struct json_object *agencyid;
    struct json_agency agjson;

    const char *idstr;
    const char *verb;
    char *encryptmethodstring = NULL;
    char *encstr = NULL;
    char *timefmtstring = NULL;
    struct json_object *parsed = NULL;
    struct json_tokener *tknr;
    liagency_t *nag = NULL;
    prov_agency_t *lea, *found;
    int parseerr = 0;

    INIT_JSON_AGENCY_PARSING
    extract_agency_json_objects(&agjson, parsed);

    nag = calloc(1, sizeof(liagency_t));
    nag->agencyid = strdup(idstr);
    nag->keepalivefreq = DEFAULT_AGENCY_KEEPALIVE_FREQ;
    nag->keepalivewait = DEFAULT_AGENCY_KEEPALIVE_WAIT;
    nag->handover_retry = DEFAULT_AGENCY_HANDOVER_RETRY;
    nag->digest.hash_method = DEFAULT_DIGEST_HASH_METHOD;
    nag->digest.sign_method = DEFAULT_DIGEST_HASH_METHOD;
    nag->digest.hash_pdulimit = DEFAULT_DIGEST_HASH_PDULIMIT;
    nag->digest.hash_timeout = DEFAULT_DIGEST_HASH_TIMEOUT;
    nag->digest.sign_timeout = DEFAULT_DIGEST_SIGN_TIMEOUT;
    nag->digest.sign_hashlimit = DEFAULT_DIGEST_SIGN_HASHLIMIT;
    nag->digest.required = 0;
    nag->encryptkey_len = 0;
    memset(nag->encryptkey, 0, OPENLI_MAX_ENCRYPTKEY_LEN);
    nag->encrypt = OPENLI_PAYLOAD_ENCRYPTION_NOT_SPECIFIED;

    EXTRACT_JSON_STRING_PARAM("hi3address", "agency", agjson.hi3addr,
            nag->hi3_ipstr, &parseerr, true);
    EXTRACT_JSON_STRING_PARAM("hi2address", "agency", agjson.hi2addr,
            nag->hi2_ipstr, &parseerr, true);
    EXTRACT_JSON_STRING_PARAM("hi3port", "agency", agjson.hi3port,
            nag->hi3_portstr, &parseerr, true);
    EXTRACT_JSON_STRING_PARAM("hi2port", "agency", agjson.hi2port,
            nag->hi2_portstr, &parseerr, true);
    EXTRACT_JSON_STRING_PARAM("agencycc", "agency", agjson.agencycc,
            nag->agencycc, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("operatorid", "agency", agjson.operatorid,
            nag->operatorid, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("altoperatorid", "agency", agjson.shortoperatorid,
            nag->shortoperatorid, &parseerr, false);

    EXTRACT_JSON_INT_PARAM("keepalivefreq", "agency", agjson.ka_freq,
            nag->keepalivefreq, &parseerr, 0, 0xFFFFFFFF, false);
    EXTRACT_JSON_INT_PARAM("keepalivewait", "agency", agjson.ka_wait,
            nag->keepalivewait, &parseerr, 0, 0xFFFFFFFF, false);
    EXTRACT_JSON_INT_PARAM("connectretrywait", "agency", agjson.ho_retry,
            nag->handover_retry, &parseerr, 1, 0xFFFF, false);
    EXTRACT_JSON_INT_PARAM("resendwindow", "agency", agjson.resend_win,
            nag->resend_window_kbs, &parseerr, 0, 1024 * 1024, false);
    EXTRACT_JSON_STRING_PARAM("timestampformat", "agency",
            agjson.timefmt, timefmtstring, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("payloadencryption", "agency",
            agjson.encryptmethod, encryptmethodstring, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("encryptionkey", "agency",
            agjson.encryptkey, encstr, &parseerr, false);

    if (parseerr) {
        goto agencyerr;
    }

    if (encryptmethodstring) {
        nag->encrypt = map_encrypt_method_string(encryptmethodstring);
        free(encryptmethodstring);
    }

    if (nag->operatorid && strlen(nag->operatorid) > 16) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>'operatorid' must be 16 characters or less</p> %s",
                update_failure_page_start, update_failure_page_end);
        goto agencyerr;
    }

    if (nag->shortoperatorid && strlen(nag->shortoperatorid) > 5) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>'altoperatorid' must be 5 characters or less</p> %s",
                update_failure_page_start, update_failure_page_end);
        goto agencyerr;
    }

    /* If client supplied an encryption key string, normalize it to 24 bytes */
    if (encstr) {
        if (openli_parse_encryption_key_string(encstr, nag->encryptkey,
                &(nag->encryptkey_len), cinfo->answerstring, 4096) < 0) {
            free(encstr);
            return -1;
        }
        free(encstr);
        encstr = NULL;
    }

    if (timefmtstring) {
        nag->digest.time_fmt = map_timestamp_format_string(timefmtstring);
        free(timefmtstring);
    }

    if (agjson.integrity) {
        if (parse_agency_integrity_options(nag, agjson.integrity, cinfo) < 0) {
            goto agencyerr;
        }
    }

    lea = calloc(1, sizeof(prov_agency_t));
    lea->ag = nag;
    lea->announcereq = 1;
    lea->digestchanged = 1;

    HASH_FIND(hh, state->interceptconf.leas, nag->agencyid,
            strlen(nag->agencyid), found);
    if (found) {
        HASH_DEL(state->interceptconf.leas, found);
        free_liagency(found->ag);
        free(found);
        verb = "modified";
    } else {
        verb = "added new";
    }
    HASH_ADD_KEYPTR(hh, state->interceptconf.leas, nag->agencyid,
            strlen(nag->agencyid), lea);
    announce_lea_to_mediators(state, lea);
    announce_digest_config_to_collectors(state, lea);

    logger(LOG_INFO, "OpenLI: %s agency '%s' via update socket.",
            verb, nag->agencyid);

    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return 0;

agencyerr:
    if (nag) {
        free_liagency(nag);
    }
    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return -1;
}

int modify_agency(update_con_info_t *cinfo, provision_state_t *state) {

    struct json_object *agencyid;
    struct json_agency agjson;

    char *encryptmethodstring = NULL;
    char *timefmtstring = NULL;
    const char *idstr = NULL;
    struct json_object *parsed = NULL;
    struct json_tokener *tknr;
    prov_agency_t *found;
    int parseerr = 0;
    liagency_t modified;
    int changed = 0;
    int medchanged = 0, colchanged = 0;
    char *encstr = NULL;
    char *prev = NULL;

    memset(&modified, 0, sizeof(modified));
    INIT_JSON_AGENCY_PARSING

    HASH_FIND(hh, state->interceptconf.leas, idstr, strlen(idstr), found);

    if (!found) {
        /* Our "modify" is actually an addition? */
        json_object_put(parsed);
        json_tokener_free(tknr);
        return add_new_agency(cinfo, state);
    }

    modified.keepalivefreq = 0xffffffff;
    modified.keepalivewait = 0xffffffff;
    modified.handover_retry = 0xffff;
    modified.resend_window_kbs = 0xffffffff;
    modified.digest.required = 0xff;
    modified.digest.hash_method = 0xff;
    modified.digest.sign_method = 0xff;
    modified.digest.hash_timeout = 0xffffffff;
    modified.digest.hash_pdulimit = 0xffffffff;
    modified.digest.sign_timeout = 0xffffffff;
    modified.digest.sign_hashlimit = 0xffffffff;
    modified.encrypt = 0xff;
    modified.encryptkey_len = 0xffffffff;
    modified.digest.time_fmt = 0xff;

    extract_agency_json_objects(&agjson, parsed);
    EXTRACT_JSON_STRING_PARAM("hi3address", "agency", agjson.hi3addr,
            modified.hi3_ipstr, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("hi2address", "agency", agjson.hi2addr,
            modified.hi2_ipstr, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("hi3port", "agency", agjson.hi3port,
            modified.hi3_portstr, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("hi2port", "agency", agjson.hi2port,
            modified.hi2_portstr, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("agencycc", "agency", agjson.agencycc,
            modified.agencycc, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("operatorid", "agency", agjson.operatorid,
            modified.operatorid, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("altoperatorid", "agency",
            agjson.shortoperatorid, modified.shortoperatorid, &parseerr, false);

    EXTRACT_JSON_INT_PARAM("keepalivefreq", "agency", agjson.ka_freq,
            modified.keepalivefreq, &parseerr, 0, 1000000, false);
    EXTRACT_JSON_INT_PARAM("keepalivewait", "agency", agjson.ka_wait,
            modified.keepalivewait, &parseerr, 0, 1000000, false);
    EXTRACT_JSON_INT_PARAM("connectretrywait", "agency", agjson.ho_retry,
            modified.handover_retry, &parseerr, 1, 60000, false);
    EXTRACT_JSON_INT_PARAM("resendwindow", "agency", agjson.resend_win,
            modified.resend_window_kbs, &parseerr, 0, 1024 * 1024, false);
    EXTRACT_JSON_STRING_PARAM("timestampformat", "agency",
            agjson.timefmt, timefmtstring, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("payloadencryption", "agency",
            agjson.encryptmethod, encryptmethodstring, &parseerr, false);
    EXTRACT_JSON_STRING_PARAM("encryptionkey", "agency",
            agjson.encryptkey, encstr, &parseerr, false);

    if (parseerr) {
        goto agencyerr;
    }

    if (modified.operatorid && strlen(modified.operatorid) > 16) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>'operatorid' must be 16 characters or less</p> %s",
                update_failure_page_start, update_failure_page_end);
        logger(LOG_INFO,
                "OpenLI: did not modify existing agency '%s' via update socket, as the provided operatorid was too long.",
                found->ag->agencyid);
        goto agencyerr;
    }

    if (modified.shortoperatorid && strlen(modified.shortoperatorid) > 5) {
        snprintf(cinfo->answerstring, 4096,
                "%s <p>'altoperatorid' must be 5 characters or less</p> %s",
                update_failure_page_start, update_failure_page_end);
        logger(LOG_INFO,
                "OpenLI: did not modify existing agency '%s' via update socket, as the provided altoperatorid was too long.",
                found->ag->agencyid);
        goto agencyerr;
    }

    if (encryptmethodstring) {
        modified.encrypt = map_encrypt_method_string(encryptmethodstring);
        free(encryptmethodstring);
    }

    if (encstr) {
        if (openli_parse_encryption_key_string(encstr, modified.encryptkey,
                &(modified.encryptkey_len), cinfo->answerstring, 4096) < 0) {
            free(encstr);
            return -1;
        }
        free(encstr);
        encstr = NULL;
    }

    if (timefmtstring) {
        modified.digest.time_fmt = map_timestamp_format_string(timefmtstring);
        free(timefmtstring);
    }

    if (agjson.integrity) {
        if (parse_agency_integrity_options(&modified, agjson.integrity,
                    cinfo) < 0) {
            goto agencyerr;
        }
    }

    if (modified.encryptkey_len != 0xffffffff) {
        if (modified.encryptkey_len != found->ag->encryptkey_len) {
            changed = 1;
            if (modified.encryptkey_len > 0) {
                memcpy(found->ag->encryptkey, modified.encryptkey,
                        modified.encryptkey_len);
            }
            if (modified.encryptkey_len < OPENLI_MAX_ENCRYPTKEY_LEN) {
                memset(found->ag->encryptkey + modified.encryptkey_len, 0,
                       OPENLI_MAX_ENCRYPTKEY_LEN - modified.encryptkey_len);
            }
            found->ag->encryptkey_len = modified.encryptkey_len;
        } else if (found->ag->encryptkey_len > 0 &&
                modified.encryptkey_len > 0 &&
                memcmp(found->ag->encryptkey, modified.encryptkey,
                        modified.encryptkey_len)) {
            // new key, same length as before but different bytes
            changed = 1;
            memcpy(found->ag->encryptkey, modified.encryptkey,
                    modified.encryptkey_len);
        }
    }

    MODIFY_STRING_MEMBER(modified.hi3_ipstr, found->ag->hi3_ipstr, &medchanged);
    MODIFY_STRING_MEMBER(modified.hi2_ipstr, found->ag->hi2_ipstr, &medchanged);
    MODIFY_STRING_MEMBER(modified.hi3_portstr, found->ag->hi3_portstr,
            &medchanged);
    MODIFY_STRING_MEMBER(modified.hi2_portstr, found->ag->hi2_portstr,
            &medchanged);

    if (modified.encrypt != 0xff &&
            modified.encrypt != found->ag->encrypt) {
        medchanged = 1;
        found->ag->encrypt = modified.encrypt;
    }

    update_intercept_timeformats(state, found->ag->agencyid,
            modified.digest.time_fmt, modified.operatorid);

    MODIFY_STRING_MEMBER(modified.agencycc, found->ag->agencycc,
            &medchanged);

    prev = found->ag->operatorid;
    MODIFY_STRING_MEMBER(modified.operatorid, found->ag->operatorid,
            &medchanged);
    if (prev != found->ag->operatorid) {
        colchanged = 1;
    }

    MODIFY_STRING_MEMBER(modified.shortoperatorid, found->ag->shortoperatorid,
            &medchanged);

    if (modified.digest.time_fmt != 0xff &&
            modified.digest.time_fmt != found->ag->digest.time_fmt) {
        found->ag->digest.time_fmt = modified.digest.time_fmt;
        medchanged = 1;
        colchanged = 1;
    }

    if (modified.digest.required != 0xff &&
                modified.digest.required != found->ag->digest.required) {
        medchanged = 1;
        colchanged = 1;
        found->ag->digest.required = modified.digest.required;
    }

    if (modified.digest.hash_method != 0xff &&
                modified.digest.hash_method != found->ag->digest.hash_method) {
        medchanged = 1;
        colchanged = 1;
        found->ag->digest.hash_method = modified.digest.hash_method;
    }

    if (modified.digest.sign_method != 0xff &&
                modified.digest.sign_method != found->ag->digest.sign_method) {
        medchanged = 1;
        colchanged = 1;
        found->ag->digest.sign_method = modified.digest.sign_method;
    }

    if (modified.digest.hash_timeout != 0xffffffff &&
                modified.digest.hash_timeout !=
                        found->ag->digest.hash_timeout) {
        medchanged = 1;
        colchanged = 1;
        found->ag->digest.hash_timeout = modified.digest.hash_timeout;
    }

    if (modified.digest.hash_pdulimit != 0xffffffff &&
                modified.digest.hash_pdulimit !=
                        found->ag->digest.hash_pdulimit) {
        medchanged = 1;
        colchanged = 1;
        found->ag->digest.hash_pdulimit = modified.digest.hash_pdulimit;
    }

    if (modified.digest.sign_timeout != 0xffffffff &&
                modified.digest.sign_timeout !=
                        found->ag->digest.sign_timeout) {
        medchanged = 1;
        colchanged = 1;
        found->ag->digest.sign_timeout = modified.digest.sign_timeout;
    }

    if (modified.digest.sign_hashlimit != 0xffffffff &&
                modified.digest.sign_hashlimit !=
                        found->ag->digest.sign_hashlimit) {
        medchanged = 1;
        colchanged = 1;
        found->ag->digest.sign_hashlimit = modified.digest.sign_hashlimit;
    }

    if (modified.keepalivefreq != 0xffffffff &&
                modified.keepalivefreq != found->ag->keepalivefreq) {
        medchanged = 1;
        found->ag->keepalivefreq = modified.keepalivefreq;
    }

    if (modified.handover_retry != 0xffff &&
                modified.handover_retry != found->ag->handover_retry) {
        medchanged = 1;
        found->ag->handover_retry = modified.handover_retry;
    }

    if (modified.resend_window_kbs != 0xffffffff &&
            modified.resend_window_kbs != found->ag->resend_window_kbs) {
        medchanged = 1;
        found->ag->resend_window_kbs = modified.resend_window_kbs;
    }

    if (modified.keepalivewait != 0xffffffff &&
                modified.keepalivewait != found->ag->keepalivewait) {
        medchanged = 1;
        found->ag->keepalivewait = modified.keepalivewait;
    }

    if (medchanged) {
        /* TODO exclude digest config from "medchanged" */
        announce_lea_to_mediators(state, found);
        changed = 1;
    }

    if (colchanged) {
        announce_digest_config_to_collectors(state, found);
        changed = 1;
    }

    if (!changed) {
        logger(LOG_INFO,
                "OpenLI: did not modify existing agency '%s' via update socket, as no agency properties had changed.",
                found->ag->agencyid);
    } else {
        logger(LOG_INFO,
                "OpenLI: modified existing agency '%s' via update socket.",
                found->ag->agencyid);
    }

    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return 0;

agencyerr:
    if (modified.hi2_ipstr) {
        free(modified.hi2_ipstr);
    }
    if (modified.hi3_ipstr) {
        free(modified.hi3_ipstr);
    }
    if (modified.hi2_portstr) {
        free(modified.hi2_portstr);
    }
    if (modified.hi3_portstr) {
        free(modified.hi3_portstr);
    }
    if (modified.agencycc) {
        free(modified.agencycc);
    }
    if (modified.operatorid) {
        free(modified.operatorid);
    }
    if (modified.shortoperatorid) {
        free(modified.shortoperatorid);
    }
    if (parsed) {
        json_object_put(parsed);
    }
    json_tokener_free(tknr);
    return -1;
}

// vim: set sw=4 tabstop=4 softtabstop=4 expandtab :

