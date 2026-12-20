#pragma once
#include "oatpp/core/Types.hpp"
#include "oatpp/core/macro/codegen.hpp"

// ─── DTO definitions ─────────────────────────────────────────────────────────
#include OATPP_CODEGEN_BEGIN(DTO)

// ---------------------------------------------------------------------------
// A single honeypot log event received from a node
// ---------------------------------------------------------------------------
class EventDto : public oatpp::DTO {
    DTO_INIT(EventDto, DTO)

    DTO_FIELD(String, node_id);           // "node-eu-west-1"
    DTO_FIELD(String, deployment_id);     // optional shared Web/SSH deployment identifier
    DTO_FIELD(String, participant_id);    // host-enriched study participant identifier
    DTO_FIELD(String, condition);         // host-enriched experimental condition
    DTO_FIELD(String, ts_host_utc);       // host-captured UTC receipt timestamp
    DTO_FIELD(String, service_type);      // "web" | "ssh" (optional; derived from protocol if absent)
    DTO_FIELD(String, protocol);          // "http" | "ssh"
    DTO_FIELD(String, event_type);        // "request" | "credential" | "ssh_auth" | "ssh_command" | …
    DTO_FIELD(String, timestamp);         // ISO-8601 from the honeypot logger
    DTO_FIELD(String, session_ref);       // session_id / connection_id
    DTO_FIELD(String, session_id);        // legacy/local HTTP field
    DTO_FIELD(String, connection_id);     // legacy/local SSH field
    DTO_FIELD(String, client_ip);
    DTO_FIELD(String, source_ip);         // alias used by SSH shipper events
    DTO_FIELD(Int32,  client_port);

    // protocol-specific fields forwarded as sub-objects
    DTO_FIELD(String, username);
    DTO_FIELD(String, password);
    DTO_FIELD(String, auth_method);       // "password" | "publickey" | …
    DTO_FIELD(Boolean, success);          // explicit auth outcome (SSH)
    DTO_FIELD(Float64, duration_sec);     // session duration on ssh_session_end
    DTO_FIELD(String, path);
    DTO_FIELD(String, method);
    DTO_FIELD(Int32,  status_code);
    DTO_FIELD(String, user_agent);
    DTO_FIELD(String, command);
    DTO_FIELD(String, raw_json);          // full original JSON (stringified)
};

// Batch ingestion request
class EventBatchDto : public oatpp::DTO {
    DTO_INIT(EventBatchDto, DTO)
    DTO_FIELD(List<Object<EventDto>>, events);
};

// ---------------------------------------------------------------------------
// Honeypot node registration / status
// ---------------------------------------------------------------------------
class NodeDto : public oatpp::DTO {
    DTO_INIT(NodeDto, DTO)

    DTO_FIELD(String, id);
    DTO_FIELD(String, node_id);
    DTO_FIELD(String, region);
    DTO_FIELD(String, ip_address);
    DTO_FIELD(String, registered_at);
    DTO_FIELD(String, last_seen);
    DTO_FIELD(String, config_hash);
    DTO_FIELD(Boolean, active);
};

class NodeRegisterDto : public oatpp::DTO {
    DTO_INIT(NodeRegisterDto, DTO)
    DTO_FIELD(String, node_id,    "node_id");
    DTO_FIELD(String, region,     "region");
    DTO_FIELD(String, ip_address, "ip_address");
    DTO_FIELD(String, api_key,    "api_key");   // plain-text, stored as hash
};

class NodeRegisterResponseDto : public oatpp::DTO {
    DTO_INIT(NodeRegisterResponseDto, DTO)
    DTO_FIELD(String, node_id);
    DTO_FIELD(String, jwt_token);   // JWT for subsequent requests
    DTO_FIELD(String, message);
};

// ---------------------------------------------------------------------------
// Session detail
// ---------------------------------------------------------------------------
class SessionDto : public oatpp::DTO {
    DTO_INIT(SessionDto, DTO)

    DTO_FIELD(String, id);
    DTO_FIELD(String, node_id);
    DTO_FIELD(String, protocol);
    DTO_FIELD(String, service_type);      // "web" | "ssh" | "unknown"
    DTO_FIELD(String, deployment_id);
    DTO_FIELD(String, participant_id);
    DTO_FIELD(String, condition);
    DTO_FIELD(String, client_ip);
    DTO_FIELD(Int32,  client_port);
    DTO_FIELD(String, geo_country);
    DTO_FIELD(String, geo_city);
    DTO_FIELD(String, geo_org);
    DTO_FIELD(String, started_at);
    DTO_FIELD(String, ended_at);
    DTO_FIELD(Float64, duration_sec);
    DTO_FIELD(Int32,  event_count);
    DTO_FIELD(String, classification);  // 'bot'|'human'|'unknown'
    DTO_FIELD(Float64, confidence);
};

// ---------------------------------------------------------------------------
// Bot/Human classification
// ---------------------------------------------------------------------------
class ClassificationDto : public oatpp::DTO {
    DTO_INIT(ClassificationDto, DTO)

    DTO_FIELD(String, session_id);
    DTO_FIELD(String, label);             // "bot"|"human"|"unknown"
    DTO_FIELD(Float64, confidence);
    DTO_FIELD(String, method);            // "rules"|"isolation_forest"|"custom_model"
    DTO_FIELD(String, features_json);     // JSON object with feature vector
    DTO_FIELD(List<String>, triggered_rules);
    DTO_FIELD(String, classified_at);
    DTO_FIELD(String, human_override);    // researcher's manual label
};

// ---------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------
class DailyStatDto : public oatpp::DTO {
    DTO_INIT(DailyStatDto, DTO)
    DTO_FIELD(String, day);
    DTO_FIELD(String, node_id);
    DTO_FIELD(String, protocol);
    DTO_FIELD(String, label);
    DTO_FIELD(Int64,  session_count);
    DTO_FIELD(Int64,  unique_ips);
    DTO_FIELD(Int64,  unique_countries);
    DTO_FIELD(Float64, avg_duration_sec);
    DTO_FIELD(Int64,  total_events);
};

class StatsResponseDto : public oatpp::DTO {
    DTO_INIT(StatsResponseDto, DTO)
    DTO_FIELD(List<Object<DailyStatDto>>, daily);
    DTO_FIELD(Int64, total_sessions);
    DTO_FIELD(Int64, total_bots);
    DTO_FIELD(Int64, total_humans);
    DTO_FIELD(Int64, total_unknown);
    DTO_FIELD(Int64, active_nodes);
};

// Stored raw event returned by GET /api/v1/events
class StoredEventDto : public oatpp::DTO {
    DTO_INIT(StoredEventDto, DTO)
    DTO_FIELD(Int64,  id);
    DTO_FIELD(String, session_id);
    DTO_FIELD(String, node_id);
    DTO_FIELD(String, deployment_id);
    DTO_FIELD(String, participant_id);
    DTO_FIELD(String, condition);
    DTO_FIELD(String, service_type);
    DTO_FIELD(String, protocol);
    DTO_FIELD(String, event_type);
    DTO_FIELD(String, client_ip);
    DTO_FIELD(String, occurred_at);
    DTO_FIELD(String, ts_host_utc);
    DTO_FIELD(String, raw_json);
};

// Cross-protocol Web <-> SSH correlation summary
class CorrelationResponseDto : public oatpp::DTO {
    DTO_INIT(CorrelationResponseDto, DTO)
    DTO_FIELD(String, client_ip);
    DTO_FIELD(String, deployment_id);
    DTO_FIELD(List<Object<SessionDto>>, web_sessions);
    DTO_FIELD(List<Object<SessionDto>>, ssh_sessions);
};

// Generic response wrapper
class StatusDto : public oatpp::DTO {
    DTO_INIT(StatusDto, DTO)
    DTO_FIELD(String, status);
    DTO_FIELD(String, message);
    DTO_FIELD(Int32,  code);
};

#include OATPP_CODEGEN_END(DTO)
