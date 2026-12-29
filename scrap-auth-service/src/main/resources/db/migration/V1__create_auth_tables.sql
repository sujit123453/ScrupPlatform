-- 1. Users Table
CREATE TABLE users (
                       id UUID PRIMARY KEY,

                       mobile_number VARCHAR(15) NOT NULL UNIQUE,

                       role VARCHAR(20) NOT NULL,

                       account_status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',

                       mobile_verified BOOLEAN NOT NULL DEFAULT FALSE,

                       created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

                       updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

                       CONSTRAINT chk_users_role
                           CHECK (role IN ('CUSTOMER', 'PICKER', 'ADMIN')),

                       CONSTRAINT chk_users_account_status
                           CHECK (account_status IN ('ACTIVE', 'BLOCKED', 'INACTIVE'))
);

-- 2. Refresh Tokens Table
CREATE TABLE refresh_tokens (
                                id UUID PRIMARY KEY,

                                user_id UUID NOT NULL,

                                token_hash VARCHAR(255) NOT NULL UNIQUE,

                                expires_at TIMESTAMPTZ NOT NULL,

                                revoked BOOLEAN NOT NULL DEFAULT FALSE,

                                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

                                CONSTRAINT fk_refresh_tokens_user
                                    FOREIGN KEY (user_id)
                                        REFERENCES users(id)
                                        ON DELETE CASCADE
);

-- 3. Indexes
CREATE INDEX idx_users_mobile_number
    ON users(mobile_number);

CREATE INDEX idx_users_role
    ON users(role);

CREATE INDEX idx_refresh_tokens_user_id
    ON refresh_tokens(user_id);

CREATE INDEX idx_refresh_tokens_expires_at
    ON refresh_tokens(expires_at);
