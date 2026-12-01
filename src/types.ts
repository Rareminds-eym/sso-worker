import type { AuthorizationCodeStore } from './durable-objects/AuthorizationCodeStore';
import type { SyncEvent } from './lib/sync-queue';
import type { CommerceProvider } from './lib/subscriptions/commerce';

// ─── EMAIL_SERVICE Types (from email-worker RPC) ───────────────
export interface EmailServiceSendRequest {
  to: string | string[];
  subject: string;
  html: string;
  text?: string;
  from?: string;
  fromName?: string;
  replyTo?: string;
  cc?: string[];
  bcc?: string[];
  metadata?: Record<string, unknown>;
}

export interface EmailServiceSendResponse {
  success: boolean;
  messageId?: string;
  customMessageId?: string;
  recipient?: string | string[];
  timestamp?: string;
  error?: string;
  errorCode?: string;
  errorType?: string;
  shouldRetry?: boolean;
}

export interface EmailServiceOTPRequest {
  mobileNumber: string;
  countryCode?: string;
  flowType?: 'SMS' | 'WHATSAPP' | 'RCS';
}

export interface EmailServiceOTPResponse {
  success: boolean;
  verificationId?: string;
  timeout?: string;
  message?: string;
  error?: string;
  retryAfter?: number;
}

export interface EmailServiceVerifyRequest {
  mobileNumber: string;
  verificationId: string;
  code: string;
  countryCode?: string;
}

export interface EmailServiceVerifyResponse {
  success: boolean;
  verified: boolean;
  message?: string;
  error?: string;
  retryAfter?: number;
}

// ─── Queue Types ───────────────────────────────────────────────
export interface QueueMessage<T = unknown> {
  readonly body: T;
  ack(): void;
  retry(): void;
}

export interface MessageBatch<T = unknown> {
  readonly queue: string;
  readonly messages: readonly QueueMessage<T>[];
}

// ─── Environment ───────────────────────────────────────────────
export interface Env {
  /** Existing payment owner RPC; absent binding makes subscription commerce unavailable. */
  PAYMENT_WORKER?: CommerceProvider;
  /** Existing platform context used to select code-owned integration profiles. */
  ENVIRONMENT?: string;
  /** Read-only named capability on the existing dashboard deployment. */
  ZOHO_CONTROL_PLANE?: { validateOperation(grant: unknown): Promise<{ allowed: boolean }>; validateProjectionReceipt?(receipt: unknown): Promise<{ allowed: boolean }>; candidateProjectionCapabilities?(): Promise<unknown> };
  SUPABASE_URL: string;
  SUPABASE_SERVICE_ROLE_KEY: string;
  JWT_PRIVATE_KEY: string;
  JWT_PUBLIC_KEY: string;
  JWT_KID: string;
  /** Positive finite JWKS validity metadata published to trusted verifiers. */
  JWKS_FRESHNESS_SECONDS: string;
  /** Previous public key PEM for key rotation (optional). Set during rotation window. */
  JWT_PUBLIC_KEY_PREVIOUS?: string;
  /** Previous key ID (optional). Set during rotation window. */
  JWT_KID_PREVIOUS?: string;
  ALLOWED_ORIGINS: string;
  RATE_LIMIT_KV: KVNamespace;
  /** Durable Object namespace for one-time cross-app authorization codes. */
  AUTH_CODE_STORE: DurableObjectNamespace<AuthorizationCodeStore>;
  /** Service binding to the email-worker for sending emails via RPC. */
  EMAIL_SERVICE: Fetcher & {
    sendEmail(params: EmailServiceSendRequest): Promise<EmailServiceSendResponse>;
    sendOTP(params: EmailServiceOTPRequest): Promise<EmailServiceOTPResponse>;
    verifyOTP(params: EmailServiceVerifyRequest): Promise<EmailServiceVerifyResponse>;
  };

  /** Base URL for the SkillPassport Pages app (e.g. https://skillpassport.rareminds.in) */
  SKILLPASSPORT_URL: string;

  /** Secret used to securely authenticate internal webhook dispatches to frontend applications */
  INTERNAL_WEBHOOK_SECRET: string;

  /** Queue for pushing auth DB sync events to SkillPassport. */
  SYNC_QUEUE: Queue<SyncEvent>;

  /** Queue for learner admission processing (parse CSV, create users). */
  LEARNER_ADMISSION_QUEUE: Queue<unknown>;

  /** Queue for sending emails (learner invitations, notifications, etc.). */
  EMAIL_QUEUE: Queue<unknown>;

  /** Comma-separated allowlist of base URLs for email links, e.g. "https://skillpassport.rareminds.in,https://courses.rareminds.in". */
  ALLOWED_APP_URLS: string;

  /**
   * @deprecated Removed in RPC architecture. Cookies are now managed by frontend applications.
   */
  REFRESH_COOKIE_DOMAIN?: string;
}

// ─── Route Configuration ───────────────────────────────────────
export interface RouteConfig {
  handler: RouteHandler;
  auth?: boolean;
}

export type RouteHandler = (
  req: Request,
  env: Env,
  ctx: ExecutionContext,
  auth?: AccessTokenPayload,
) => Promise<Response>;

// ─── JWT Payload (aligned with auth-core AuthUser) ─────────────
export interface AccessTokenPayload {
  sub: string;
  email: string;
  org_id: string;
  roles: string[];
  products: string[];
  membership_status: MembershipStatus;
  is_email_verified: boolean;
  user_metadata?: Record<string, unknown>;
}

// ─── JWT Claims from get_jwt_claims() RPC ──────────────────────
export interface JwtClaims {
  roles: string[];
  products: string[];
  membership_status: MembershipStatus;
}

// ─── Database Models (aligned to actual Supabase schema) ───────
export interface User {
  id: string;
  email: string;
  password_hash: string;
  is_email_verified: boolean;
  is_blocked: boolean;
  last_login_at: string | null;
  created_at: string;
  updated_at: string;
  user_metadata?: Record<string, unknown>;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  created_by: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
}

export type MembershipStatus = "active" | "inactive" | "suspended" | "expired";

export interface Membership {
  id: string;
  user_id: string;
  org_id: string;
  status: MembershipStatus;
  created_at: string;
}

export interface Role {
  id: string;
  name: string;
  description: string | null;
  created_at: string;
}

export interface MembershipRole {
  id: string;
  membership_id: string;
  role_id: string;
  created_at: string;
}

export interface Product {
  id: string;
  code: string;
  name: string;
  description: string | null;
  created_at: string;
}

export interface OrganizationProduct {
  id: string;
  org_id: string;
  product_id: string;
  active: boolean;
  created_at: string;
}

export interface MembershipProduct {
  id: string;
  membership_id: string;
  product_id: string;
  created_at: string;
}

export interface Session {
  id: string;
  user_id: string;
  org_id: string | null;
  refresh_token_hash: string;
  user_agent: string | null;
  ip_address: string | null;
  revoked: boolean;
  expires_at: string;
  created_at: string;
  rotated_from: string | null;
  last_used_at: string | null;
  device_info: Record<string, unknown> | null;
  family_id: string | null;
  family_created_at: string | null;
}

export interface Invite {
  id: string;
  email: string;
  org_id: string;
  role: string[];
  token_hash: string | null;
  invited_by: string | null;
  expires_at: string | null;
  accepted: boolean;
  accepted_at: string | null;
  created_at: string | null;
}

// ─── Request Bodies ────────────────────────────────────────────
export interface SignupBody {
  email: string;
  password: string;
  org_name: string;
  /** Role to assign in addition to 'owner' (e.g., 'college_admin', 'school_admin', 'university_admin'). */
  role: string;
  redirect_url?: string;
  user_metadata?: Record<string, unknown>;
}

export interface LoginBody {
  email: string;
  password: string;
}

/** Identity profile forwarded by a trusted gateway after OAuth code exchange. */
export interface OAuthLoginBody {
  /** Must be "google" (v1). */
  provider: string;
  /** Provider-stable subject id (Google `sub`). */
  provider_user_id: string;
  email: string;
  /** Auto-linking is only allowed when the provider verified the email. */
  email_verified: boolean;
  name?: string | null;
  picture?: string | null;
}

export interface SwitchOrgBody {
  org_id: string;
}

export interface InviteBody {
  email: string;
  org_id: string;
  role: string[];
  redirect_url?: string;
}

export interface AcceptInviteBody {
  token: string;
  password?: string;
}

export interface SignupMemberBody {
  email: string;
  password: string;
  role: string;
  org_id?: string;
  redirect_url?: string;
  user_metadata?: Record<string, unknown>;
}

// ─── Database Models (aligned to actual Supabase schema) ───────
export interface SalesUser {
  id: string;
  email: string;
  full_name?: string;
  first_name?: string;
  last_name?: string;
  company?: string;
  phone?: string;
  created_at?: string;
  updated_at?: string;
}

export interface SalesSubscription {
  id: string;
  user_id: string;
  email?: string;
  full_name?: string;
  plan_type: string;
  status: string;
  plan_amount?: number;
  billing_cycle?: string;
  phone?: string;
  subscription_start_date?: string;
  subscription_end_date?: string;
  created_at?: string;
  updated_at?: string;
}

// ─── Career AI credit wallet (decimal amounts cross as strings) ───
export interface CareerCreditBalance {
  ok: boolean;
  error?: string;
  account_id?: string;
  product_id?: string;
  granted_credits?: string;
  spent_credits?: string;
  remaining_credits?: string;
  revision?: number;
  active_operation_id?: string | null;
  has_pending_cost?: boolean;
}

export interface BeginCareerOperationResult {
  ok: boolean;
  error?: string;
  duplicate?: boolean;
  account_id?: string;
  operation_record_id?: string;
  policy_id?: string;
  execution_id?: string;
  revision?: number;
  active_operation_id?: string;
  spent_credits?: string;
  granted_credits?: string;
}

export interface RegisterCareerInvocationResult {
  ok: boolean;
  error?: string;
  usage_id?: string;
  revision?: number;
  duplicate?: boolean;
  state?: string;
}

export interface SettleCareerInvocationResult {
  ok: boolean;
  error?: string;
  duplicate?: boolean;
  credits_used?: string;
  spent_credits?: string;
  remaining_credits?: string;
  revision?: number;
  cost_state?: string;
  clash_usage_id?: string;
}

export interface FinishCareerOperationResult {
  ok: boolean;
  error?: string;
  duplicate?: boolean;
  state?: string;
  open_invocations?: number;
}
