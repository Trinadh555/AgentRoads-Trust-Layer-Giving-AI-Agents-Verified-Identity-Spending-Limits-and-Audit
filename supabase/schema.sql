-- ---------------------------------------------------------------------
-- ONLY IF you already ran the OLD schema.sql from earlier: select and run these
-- two lines first (they delete the old tables), then run the rest of this file.
-- ---------------------------------------------------------------------
-- drop table if exists ledger, approvals, delegations, policies, audit_log, users cascade;
-- drop table if exists audit_logs, request_nonces, permissions, wallets, agents cascade;

-- =====================================================================
-- AgentRoads: Supabase (Postgres) schema
-- Supabase Dashboard -> SQL Editor -> New query -> paste -> Run
-- Matches backend/database.py exactly. (The backend also auto-creates
-- missing tables on startup, but this file adds RLS + audit immutability.)
-- =====================================================================

create table if not exists agents (
  agent_id    varchar primary key,
  name        varchar not null,
  public_key  text not null,
  status      varchar not null default 'ACTIVE',
  created_at  timestamp,
  revoked_at  timestamp
);

create table if not exists permissions (
  permission_id       varchar primary key,
  user_id             varchar not null,
  agent_id            varchar not null,
  allowed_action      varchar not null,
  allowed_merchant    varchar not null,
  max_spend_limit     double precision not null,
  approval_threshold  double precision not null,
  daily_budget        double precision,
  expires_at          timestamp not null,
  is_revoked          boolean not null default false,
  created_at          timestamp
);
create index if not exists ix_permissions_agent on permissions(agent_id);

create table if not exists wallets (
  user_id  varchar primary key,
  balance  double precision not null default 10000
);

create table if not exists request_nonces (
  agent_id    varchar not null,
  nonce       varchar not null,
  created_at  timestamp,
  primary key (agent_id, nonce)
);

create table if not exists audit_logs (
  log_id             varchar primary key,
  seq                integer not null unique,
  agent_id           varchar not null,
  action             varchar not null,
  merchant           varchar not null,
  amount             double precision not null,
  payload_json       text not null,
  signature          text not null,
  decision           varchar not null,
  reason             varchar,
  receipt_hash       varchar,
  receipt_signature  text,
  result_json        text,
  ref_log_id         varchar,
  prev_hash          varchar not null,
  hash               varchar not null,
  created_at         timestamp
);
create index if not exists ix_audit_agent  on audit_logs(agent_id);
create index if not exists ix_audit_ref    on audit_logs(ref_log_id);

-- ---------------------------------------------------------------------
-- Audit log is append-only AT THE DATABASE LEVEL: no UPDATE, no DELETE.
-- (Plus the hash chain in the app detects any tampering done another way.)
-- ---------------------------------------------------------------------
create or replace function audit_logs_block_changes() returns trigger
language plpgsql as $$
begin
  raise exception 'audit_logs is append-only';
end $$;

drop trigger if exists trg_audit_logs_immutable on audit_logs;
create trigger trg_audit_logs_immutable
  before update or delete on audit_logs
  for each row execute function audit_logs_block_changes();

-- ---------------------------------------------------------------------
-- Lock every table from Supabase's public API (anon/authenticated keys).
-- The gateway connects with the database password (postgres role), which
-- bypasses RLS, so the app keeps working.
-- ---------------------------------------------------------------------
alter table agents          enable row level security;
alter table permissions     enable row level security;
alter table wallets         enable row level security;
alter table request_nonces  enable row level security;
alter table audit_logs      enable row level security;
