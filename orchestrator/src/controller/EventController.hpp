#pragma once

#include "../db/DbClient.hpp"
#include "../dto/Dtos.hpp"
#include "oatpp/core/macro/component.hpp"
#include "oatpp/web/server/api/ApiController.hpp"
#include "oatpp/parser/json/mapping/ObjectMapper.hpp"
#include "../worker/EventQueueWorker.hpp"

#include <algorithm>
#include <cctype>
#include <initializer_list>

#include OATPP_CODEGEN_BEGIN(ApiController)

class EventController : public oatpp::web::server::api::ApiController {
public:
    EventController(OATPP_COMPONENT(std::shared_ptr<ObjectMapper>, objectMapper),
                    OATPP_COMPONENT(std::shared_ptr<EventQueueWorker>, eventQueue))
        : ApiController(objectMapper), m_eventQueue(eventQueue) {}

    static std::shared_ptr<EventController> createShared(
            OATPP_COMPONENT(std::shared_ptr<ObjectMapper>, objectMapper),
            OATPP_COMPONENT(std::shared_ptr<EventQueueWorker>, eventQueue)) {
        return std::make_shared<EventController>(objectMapper, eventQueue);
    }

private:
    std::shared_ptr<EventQueueWorker> m_eventQueue;

public:

    // ── POST /api/v1/events ──────────────────────────────────────────────────

    ENDPOINT_INFO(ingestEvents) {
        info->summary     = "Ingest a batch of honeypot events";
        info->description =
            "Accepts a batch of log events from a honeypot node. Each event is "
            "upserted into a session, stored as a raw event, and (if applicable) "
            "decomposed into credential or HTTP-request sub-records.\n\n"
            "Requires the `X-Node-Id` header (set automatically by the auth "
            "interceptor after JWT validation) and a `Authorization: Bearer <token>` header.";
        info->tags.push_back("Events");
        info->addConsumes<Object<EventBatchDto>>("application/json");
        info->addResponse<Object<StatusDto>>(Status::CODE_200, "application/json");
        info->addResponse<Object<StatusDto>>(Status::CODE_400, "application/json");
        info->addResponse<Object<StatusDto>>(Status::CODE_401, "application/json");
    }
    ENDPOINT("POST", "/api/v1/events", ingestEvents,
             BODY_DTO(Object<EventBatchDto>, body),
             REQUEST(std::shared_ptr<IncomingRequest>, request)) {
        OATPP_COMPONENT(std::shared_ptr<DbClient>, db);
        auto nodeIdHdr = request->getHeader("X-Node-Id");
        if (!nodeIdHdr) {
            return createResponse(Status::CODE_400, "Missing X-Node-Id header");
        }
        std::string nid = nodeIdHdr->c_str();
        db->updateNodeLastSeen(nid);

        if (!body || !body->events) {
            return createResponse(Status::CODE_400, "Empty event batch");
        }

        int ingested = 0;
        int skipped = 0;
        for (auto& ev : *body->events) {
            if (!ev) continue;
            std::string proto      = normalizeProtocol(ev->protocol ? ev->protocol->c_str() : "");
            std::string svcType    = normalizeServiceType(
                ev->service_type ? ev->service_type->c_str() : "", proto);
            std::string deployId      = ev->deployment_id ? ev->deployment_id->c_str() : "";
            std::string participantId = ev->participant_id ? ev->participant_id->c_str() : "";
            std::string conditionVal  = ev->condition ? ev->condition->c_str() : "";
            std::string tsHostUtc     = ev->ts_host_utc ? ev->ts_host_utc->c_str() : "";
            std::string etype         = normalizeEventType(ev->event_type ? ev->event_type->c_str() : "");
            std::string sessionRef    = firstNonEmpty({
                ev->session_ref ? ev->session_ref->c_str() : "",
                ev->session_id ? ev->session_id->c_str() : "",
                ev->connection_id ? ev->connection_id->c_str() : ""
            });
            std::string clientIp      = firstNonEmpty({
                ev->client_ip ? ev->client_ip->c_str() : "",
                ev->source_ip ? ev->source_ip->c_str() : ""
            });
            int         port          = ev->client_port ? *ev->client_port         : 0;
            std::string ts            = ev->timestamp   ? ev->timestamp->c_str()   : "";

            if (sessionRef.empty()) {
                ++skipped;
                continue;
            }

            auto geo  = db->geoLookup(clientIp);
            auto uuid = db->upsertSession(nid, proto, sessionRef,
                                           clientIp, port, ts, geo, svcType, deployId,
                                           participantId, conditionVal);
            if (uuid.empty()) {
                ++skipped;
                continue;
            }

            std::string rawJson = ev->raw_json ? ev->raw_json->c_str() : "{}";

            if (etype == "credential" || etype == "login" || etype == "ssh_auth") {
                db->insertEvent(uuid, nid, proto, etype, ts, rawJson, tsHostUtc, participantId, conditionVal);
                std::string user = ev->username ? ev->username->c_str() : "";
                std::string pass = ev->password ? ev->password->c_str() : "";
                bool success = ev->success
                    ? static_cast<bool>(*ev->success)
                    : (rawJson.find("\"valid_credentials") != std::string::npos);
                db->insertCredential(uuid, nid, proto, user, pass, ts, success);
            } else if (etype == "request" && proto == "http") {
                ScanEventData s_data;
                s_data.session_uuid = uuid;
                s_data.node_id = nid;
                s_data.protocol = proto;
                s_data.event_type = etype;
                s_data.occurred_at = ts;
                s_data.raw_json = rawJson;
                s_data.method = ev->method ? ev->method->c_str() : "";
                s_data.path = ev->path ? ev->path->c_str() : "";
                s_data.status_code = ev->status_code ? *ev->status_code : 0;
                s_data.user_agent = ev->user_agent ? ev->user_agent->c_str() : "";
                m_eventQueue->enqueue(s_data);
            } else {
                db->insertEvent(uuid, nid, proto, etype, ts, rawJson, tsHostUtc, participantId, conditionVal);
                if (etype == "ssh_session_end" || etype == "disconnect") {
                    double dur = ev->duration_sec ? static_cast<double>(*ev->duration_sec) : 0.0;
                    db->closeSession(uuid, ts, dur);
                }
            }
            ++ingested;
        }

        auto resp    = StatusDto::createShared();
        resp->status  = "ok";
        resp->message = "Events ingested: " + std::to_string(ingested) +
                        ", skipped: " + std::to_string(skipped);
        resp->code    = 200;
        return createDtoResponse(Status::CODE_200, resp);
    }

    // ── GET /api/v1/sessions ─────────────────────────────────────────────────

    ENDPOINT_INFO(listSessions) {
        info->summary     = "List sessions (paginated)";
        info->description =
            "Returns a paginated list of attack sessions. Optionally filter by "
            "`node_id`. Use `limit` and `offset` for pagination (default: limit=50).";
        info->tags.push_back("Sessions");
        info->queryParams.add<String>("node_id").description  = "Filter by node ID (optional)";
        info->queryParams.add<UInt32>("limit").description    = "Max results (default 50)";
        info->queryParams.add<UInt32>("offset").description   = "Pagination offset (default 0)";
        info->addResponse<List<Object<SessionDto>>>(Status::CODE_200, "application/json");
    }
    ENDPOINT("GET", "/api/v1/sessions", listSessions,
             QUERY(String,  node_id, "node_id"),
             QUERY(UInt32,  limit,   "limit"),
             QUERY(UInt32,  offset,  "offset")) {
        OATPP_COMPONENT(std::shared_ptr<DbClient>, db);
        std::string nid = node_id ? node_id->c_str() : "";
        int lim = limit  ? (int)*limit  : 50;
        int off = offset ? (int)*offset : 0;
        auto sessions = db->listSessions(nid, lim, off);
        auto list = oatpp::List<oatpp::Object<SessionDto>>::createShared();
        for (auto& s : sessions) list->push_back(s);
        return createDtoResponse(Status::CODE_200, list);
    }

    // ── GET /api/v1/events ───────────────────────────────────────────────────

    ENDPOINT_INFO(listEvents) {
        info->summary     = "Query stored raw events across Web and SSH services";
        info->description = "Filter events by `protocol` (http|ssh), `deployment_id`, or `client_ip`.";
        info->tags.push_back("Events");
        info->queryParams.add<String>("protocol").description      = "Filter by protocol: http | ssh (optional)";
        info->queryParams.add<String>("deployment_id").description = "Filter by shared deployment_id (optional)";
        info->queryParams.add<String>("client_ip").description     = "Filter by attacker source IP (optional)";
        info->queryParams.add<UInt32>("limit").description         = "Max rows (default 100, max 500)";
        info->addResponse<List<Object<StoredEventDto>>>(Status::CODE_200, "application/json");
    }
    ENDPOINT("GET", "/api/v1/events", listEvents,
             QUERY(String, protocol,      "protocol",      ""),
             QUERY(String, deployment_id, "deployment_id", ""),
             QUERY(String, client_ip,     "client_ip",     ""),
             QUERY(UInt32, limit,         "limit",         100)) {
        OATPP_COMPONENT(std::shared_ptr<DbClient>, db);
        std::string proto = protocol ? lower(protocol->c_str()) : "";
        std::string dep   = deployment_id ? deployment_id->c_str() : "";
        std::string ip    = client_ip ? client_ip->c_str() : "";
        int lim           = limit ? static_cast<int>(*limit) : 100;
        auto rows = db->listEvents(proto, dep, ip, lim);
        auto list = oatpp::List<oatpp::Object<StoredEventDto>>::createShared();
        for (auto& r : rows) list->push_back(r);
        return createDtoResponse(Status::CODE_200, list);
    }

    // ── GET /api/v1/correlation ──────────────────────────────────────────────

    ENDPOINT_INFO(correlateSessions) {
        info->summary     = "Correlate Web reconnaissance with SSH pivots";
        info->description = "Groups Web and SSH sessions by `client_ip` and/or `deployment_id`.";
        info->tags.push_back("Sessions");
        info->queryParams.add<String>("client_ip").description     = "Attacker IP address (optional)";
        info->queryParams.add<String>("deployment_id").description = "Deployment ID (optional)";
        info->queryParams.add<UInt32>("limit").description         = "Max sessions (default 50)";
        info->addResponse<Object<CorrelationResponseDto>>(Status::CODE_200, "application/json");
    }
    ENDPOINT("GET", "/api/v1/correlation", correlateSessions,
             QUERY(String, client_ip,     "client_ip",     ""),
             QUERY(String, deployment_id, "deployment_id", ""),
             QUERY(UInt32, limit,         "limit",         50)) {
        OATPP_COMPONENT(std::shared_ptr<DbClient>, db);
        std::string ip  = client_ip ? client_ip->c_str() : "";
        std::string dep = deployment_id ? deployment_id->c_str() : "";
        int lim         = limit ? static_cast<int>(*limit) : 50;
        return createDtoResponse(Status::CODE_200, db->correlateSessions(ip, dep, lim));
    }

private:
    static std::string lower(std::string value) {
        std::transform(value.begin(), value.end(), value.begin(),
                       [](unsigned char c) { return std::tolower(c); });
        return value;
    }

    static std::string normalizeProtocol(const std::string& value) {
        auto protocol = lower(value);
        if (protocol == "http" || protocol == "ssh") return protocol;
        if (protocol == "web") return "http";
        return "unknown";
    }

    static std::string normalizeServiceType(const std::string& value,
                                            const std::string& proto) {
        auto svc = lower(value);
        if (svc == "web" || svc == "ssh") return svc;
        if (proto == "ssh") return "ssh";
        if (proto == "http") return "web";
        return "unknown";
    }

    static std::string normalizeEventType(const std::string& value) {
        auto eventType = lower(value);
        if (eventType == "login") return "credential";
        return eventType.empty() ? "unknown" : eventType;
    }

    static std::string firstNonEmpty(std::initializer_list<std::string> values) {
        for (const auto& value : values) {
            if (!value.empty()) return value;
        }
        return "";
    }
};

#include OATPP_CODEGEN_END(ApiController)
