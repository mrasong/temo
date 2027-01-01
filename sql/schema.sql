CREATE TABLE IF NOT EXISTS pages (
    id           TEXT PRIMARY KEY,              -- 短 ID 或自定义 slug (3-32 位 [a-z0-9-])
    owner        TEXT NOT NULL CHECK (owner <> ''), -- 归属人（ClientID 取 "/" 前部分，小写）
    format       TEXT NOT NULL,                 -- 'html' | 'md' | 'txt' | 'json'
    encoding     TEXT NOT NULL DEFAULT 'gzip',  -- 'gzip' | 'identity'
    body         BLOB NOT NULL,                 -- 渲染后的完整 HTML（默认 gzip 压缩）
    raw_body     BLOB,                          -- 可选：Markdown 原始源码（同 encoding，供 /:id.raw 访问；仅 md 存储）
    size         INTEGER NOT NULL,              -- 原始未压缩字节数（供 temo ls 展示）
    max_views    INTEGER NOT NULL DEFAULT 0,    -- 0 不限次；大于 0 为阅后即焚最大访问次数
    views        INTEGER NOT NULL DEFAULT 0,    -- 已访问次数
    sandbox      INTEGER NOT NULL DEFAULT 0,    -- 1 时附加 CSP sandbox 头隔离脚本
    expires_at   INTEGER NOT NULL,              -- Unix 秒级时间戳（-1 表示永不过期）
    created_at   INTEGER NOT NULL
);

-- 避免 Cron / 定时清理触发全表扫描，保护 D1 免费读行数配额
CREATE INDEX IF NOT EXISTS idx_pages_expires_at ON pages(expires_at);
CREATE INDEX IF NOT EXISTS idx_pages_owner_expires ON pages(owner, expires_at);
