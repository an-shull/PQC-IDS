CREATE TABLE IF NOT EXISTS traffic_metadata (
    id BIGSERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ,
    src_ip INET,
    dst_ip INET,
    src_port INTEGER,
    dst_port INTEGER,
    protocol VARCHAR(16),
    tls_version VARCHAR(32),
    cipher_suite VARCHAR(128),
    sni TEXT,
    ja3 VARCHAR(64),
    ja3s VARCHAR(64),
    packet_length INTEGER,
    tls_record_size INTEGER,
    handshake_message_length INTEGER,
    key_share_size INTEGER,
    certificate_size INTEGER,
    extension_order TEXT,
    inter_arrival_ms DOUBLE PRECISION,
    handshake_sequence TEXT,
    flow_packets INTEGER,
    flow_bytes INTEGER,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS detection_results (
    id BIGSERIAL PRIMARY KEY,
    anomaly_score DOUBLE PRECISION NOT NULL,
    anomaly_probability DOUBLE PRECISION NOT NULL,
    is_anomaly BOOLEAN NOT NULL,
    label VARCHAR(32) NOT NULL,
    confidence DOUBLE PRECISION NOT NULL,
    reasons TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

