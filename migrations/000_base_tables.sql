-- Base tables for MCP API key authentication and usage tracking
-- Run this migration first to set up the required schema.

-- API keys table (production)
CREATE TABLE api_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT NOT NULL,
    key TEXT UNIQUE NOT NULL,
    blocked BOOLEAN DEFAULT false,
    allowed_projects TEXT[] DEFAULT '{}',
    organization_id UUID,
    created_at TIMESTAMPTZ DEFAULT now()
);

-- Usage tracking table (production)
CREATE TABLE usage (
    api_key TEXT PRIMARY KEY,
    request_count INTEGER DEFAULT 0,
    input_tokens INTEGER DEFAULT 0,
    output_tokens INTEGER DEFAULT 0,
    organization_id UUID,
    last_used TIMESTAMPTZ
);

-- Indexes
CREATE INDEX idx_api_keys_email ON api_keys(email);
CREATE INDEX idx_api_keys_key ON api_keys(key);
CREATE INDEX idx_api_keys_org ON api_keys(organization_id);
CREATE INDEX idx_usage_org ON usage(organization_id);

-- Dev table variants (for ENV=dev separation)
CREATE TABLE api_keys_dev (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT NOT NULL,
    key TEXT UNIQUE NOT NULL,
    blocked BOOLEAN DEFAULT false,
    allowed_projects TEXT[] DEFAULT '{}',
    organization_id UUID,
    created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE usage_dev (
    api_key TEXT PRIMARY KEY,
    request_count INTEGER DEFAULT 0,
    input_tokens INTEGER DEFAULT 0,
    output_tokens INTEGER DEFAULT 0,
    organization_id UUID,
    last_used TIMESTAMPTZ
);

CREATE INDEX idx_api_keys_dev_email ON api_keys_dev(email);
CREATE INDEX idx_api_keys_dev_key ON api_keys_dev(key);
CREATE INDEX idx_api_keys_dev_org ON api_keys_dev(organization_id);
CREATE INDEX idx_usage_dev_org ON usage_dev(organization_id);
