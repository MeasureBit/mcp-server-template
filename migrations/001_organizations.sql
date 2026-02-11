-- White-label organizations for multi-tenant MCP
-- Each org maps to a CNAME domain and has its own branding

-- Organizations table
CREATE TABLE organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT UNIQUE NOT NULL,
    brand_name TEXT NOT NULL,
    favicon_url TEXT,
    cname_domain TEXT UNIQUE NOT NULL,
    created_at TIMESTAMPTZ DEFAULT now()
);

-- Add organization FK to api_keys
ALTER TABLE api_keys
    ADD CONSTRAINT fk_api_keys_org FOREIGN KEY (organization_id) REFERENCES organizations(id);

-- Add organization FK to usage
ALTER TABLE usage
    ADD CONSTRAINT fk_usage_org FOREIGN KEY (organization_id) REFERENCES organizations(id);

-- Index for Host header -> org lookup
CREATE INDEX idx_organizations_cname ON organizations(cname_domain);

-- Dev table variants
ALTER TABLE api_keys_dev
    ADD CONSTRAINT fk_api_keys_dev_org FOREIGN KEY (organization_id) REFERENCES organizations(id);

ALTER TABLE usage_dev
    ADD CONSTRAINT fk_usage_dev_org FOREIGN KEY (organization_id) REFERENCES organizations(id);

CREATE INDEX idx_api_keys_dev_org_fk ON api_keys_dev(organization_id);
CREATE INDEX idx_usage_dev_org_fk ON usage_dev(organization_id);
