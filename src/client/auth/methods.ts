import { Collection, Setting } from "../area.ts";
import type { VaultConnection } from "../connection.ts";
import type { AuthInfo, CallOptions, Duration } from "../types.ts";
import { checkName } from "../wire.ts";
import { LoginArea, type TokenFields, type TokenSettings } from "./shared.ts";

/** A name and a password, for userpass and LDAP. */
export interface PasswordCredentials {
  readonly username: string;
  readonly password: string;
}

// ---- Userpass ---------------------------------------------------------------------------------------------------

/** A stored user with a password. */
export type UserpassUser = TokenFields;

/** Settings of a user with a password. */
export interface UserpassUserSettings extends TokenSettings {
  readonly password?: string;
  /** A bcrypt hash instead of the password. */
  readonly passwordHash?: string;
}

/** Logins with a name and a password that the server stores. */
export class UserpassAuth extends LoginArea {
  readonly users: Collection<UserpassUser, UserpassUserSettings>;

  constructor(vault: VaultConnection, mount = "userpass") {
    super(vault, `auth/${mount}`);
    this.users = new Collection(vault, this.mount, "users");
  }

  login(credentials: PasswordCredentials, options?: CallOptions): Promise<AuthInfo> {
    return this.enter(`login/${checkName(credentials.username)}`, { password: credentials.password }, options);
  }

  changePassword(username: string, password: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", `users/${checkName(username)}/password`, { password }, options, true);
  }

  changePolicies(username: string, tokenPolicies: readonly string[], options?: CallOptions): Promise<void> {
    return this.tell("POST", `users/${checkName(username)}/policies`, { tokenPolicies }, options, true);
  }
}

// ---- JWT and OIDC -----------------------------------------------------------------------------------------------

/** A signed token and the role that accepts it. */
export interface JwtCredentials {
  readonly jwt: string;
  /** The default role of the mount when left out. */
  readonly role?: string | undefined;
}

/** How the server checks signed tokens. */
export interface JwtConfig {
  readonly oidcDiscoveryUrl: string;
  readonly oidcDiscoveryCaPem: string;
  readonly oidcClientId: string;
  readonly oidcResponseMode: string;
  readonly oidcResponseTypes: readonly string[];
  readonly jwksUrl: string;
  readonly jwksCaPem: string;
  readonly jwksPairs?: readonly { readonly jwksUrl: string; readonly jwksCaPem: string }[];
  readonly jwtValidationPubkeys: readonly string[];
  readonly jwtSupportedAlgs: readonly string[];
  readonly boundIssuer: string;
  readonly defaultRole: string;
  readonly providerConfig: Readonly<Record<string, unknown>>;
  readonly namespaceInState: boolean;
}

/** Where the keys for signed tokens come from. Give one source: a discovery address, a key set or public keys. */
export interface JwtConfigSettings extends Partial<JwtConfig> {
  readonly oidcClientSecret?: string;
}

/** A stored role for signed tokens. */
export interface JwtRole extends TokenFields {
  readonly roleType: "jwt" | "oidc";
  readonly userClaim: string;
  readonly userClaimJsonPointer: boolean;
  readonly groupsClaim: string;
  readonly boundAudiences: readonly string[] | null;
  readonly boundSubject: string;
  readonly boundClaims: Readonly<Record<string, unknown>> | null;
  readonly boundClaimsType: "string" | "glob";
  readonly claimMappings: Readonly<Record<string, string>> | null;
  readonly allowedRedirectUris: readonly string[] | null;
  readonly oidcScopes: readonly string[] | null;
  readonly verboseOidcLogging: boolean;
  /** Seconds. */
  readonly expirationLeeway: number;
  readonly notBeforeLeeway: number;
  readonly clockSkewLeeway: number;
  readonly maxAge: number;
}

/** Which signed tokens a role accepts, and what they may do. */
export interface JwtRoleSettings extends TokenSettings {
  readonly roleType?: "jwt" | "oidc";
  /** The claim that names the user, such as "sub". */
  readonly userClaim?: string;
  readonly userClaimJsonPointer?: boolean;
  readonly groupsClaim?: string;
  readonly boundAudiences?: readonly string[];
  readonly boundSubject?: string;
  /** Claims and the values they must have. */
  readonly boundClaims?: Readonly<Record<string, unknown>>;
  readonly boundClaimsType?: "string" | "glob";
  /** Claims to copy into the notes of the token. */
  readonly claimMappings?: Readonly<Record<string, string>>;
  readonly allowedRedirectUris?: readonly string[];
  readonly oidcScopes?: readonly string[];
  readonly verboseOidcLogging?: boolean;
  readonly expirationLeeway?: Duration;
  readonly notBeforeLeeway?: Duration;
  readonly clockSkewLeeway?: Duration;
  readonly maxAge?: Duration;
}

/** Logins with signed tokens (JWT) and with single sign-on in the browser (OIDC). */
export class JwtAuth extends LoginArea {
  readonly config: Setting<JwtConfig, JwtConfigSettings>;
  readonly roles: Collection<JwtRole, JwtRoleSettings>;

  constructor(vault: VaultConnection, mount = "jwt") {
    super(vault, `auth/${mount}`);
    this.config = new Setting(vault, this.mount, "config");
    this.roles = new Collection(vault, this.mount, "role");
  }

  login(credentials: JwtCredentials, options?: CallOptions): Promise<AuthInfo> {
    return this.enter("login", credentials, options);
  }

  /** The page where the user signs in. Send the browser there, and give what comes back to `finishOidc`. */
  async startOidc(request: { readonly redirectUri: string; readonly role?: string; readonly clientNonce?: string }, options?: CallOptions): Promise<string> {
    return (await this.call<{ authUrl: string }>("POST", "oidc/auth_url", request, { ...options, token: options?.token ?? null })).authUrl;
  }

  /** Ends a sign-on with the `state` and `code` that the browser brought back. */
  async finishOidc(answer: { readonly state: string; readonly code: string; readonly clientNonce?: string }, options?: CallOptions): Promise<AuthInfo> {
    return this.enter("oidc/callback", {}, options, { state: answer.state, code: answer.code, client_nonce: answer.clientNonce });
  }
}

// ---- LDAP -------------------------------------------------------------------------------------------------------

/** How the server reaches the directory. Passwords are left out. */
export interface LdapConfig extends TokenFields {
  readonly url: string;
  readonly binddn: string;
  readonly userdn: string;
  readonly userattr: string;
  readonly userfilter: string;
  readonly groupdn: string;
  readonly groupattr: string;
  readonly groupfilter: string;
  readonly upndomain: string;
  readonly discoverdn: boolean;
  readonly starttls: boolean;
  readonly insecureTls: boolean;
  readonly certificate: string;
  readonly tlsMinVersion: string;
  readonly tlsMaxVersion: string;
  readonly caseSensitiveNames: boolean;
  readonly denyNullBind: boolean;
  readonly anonymousGroupSearch: boolean;
  readonly useTokenGroups: boolean;
  readonly usernameAsAlias: boolean;
  readonly dereferenceAliases: string;
  readonly maxPageSize: number;
  /** Seconds. */
  readonly requestTimeout: number;
  readonly connectionTimeout: number;
}

/** Address, search and login of the directory. */
export interface LdapConfigSettings extends TokenSettings, Partial<Omit<LdapConfig, keyof TokenFields | "requestTimeout" | "connectionTimeout">> {
  readonly bindpass?: string;
  readonly clientTlsCert?: string;
  readonly clientTlsKey?: string;
  readonly requestTimeout?: Duration;
  readonly connectionTimeout?: Duration;
}

/** Logins with the names and passwords of a directory. */
export class LdapAuth extends LoginArea {
  readonly config: Setting<LdapConfig, LdapConfigSettings>;
  /** Policies for groups of the directory. */
  readonly groups: Collection<{ readonly policies: readonly string[] }>;
  /** Policies and further groups for single users. */
  readonly users: Collection<{ readonly policies: readonly string[]; readonly groups: string }, { readonly policies?: readonly string[]; readonly groups?: readonly string[] }>;

  constructor(vault: VaultConnection, mount = "ldap") {
    super(vault, `auth/${mount}`);
    this.config = new Setting(vault, this.mount, "config");
    this.groups = new Collection(vault, this.mount, "groups");
    this.users = new Collection(vault, this.mount, "users");
  }

  login(credentials: PasswordCredentials, options?: CallOptions): Promise<AuthInfo> {
    return this.enter(`login/${checkName(credentials.username)}`, { password: credentials.password }, options);
  }

  /** Changes the password that the server uses for the directory. */
  rotateRoot(options?: CallOptions): Promise<void> {
    return this.tell("POST", "config/rotate-root", undefined, options);
  }
}

// ---- Certificates -----------------------------------------------------------------------------------------------

/** A stored role for client certificates. */
export interface CertRole extends TokenFields {
  readonly certificate: string;
  readonly displayName: string;
  readonly allowedNames: readonly string[];
  readonly allowedCommonNames: readonly string[];
  readonly allowedDnsSans: readonly string[];
  readonly allowedEmailSans: readonly string[];
  readonly allowedUriSans: readonly string[];
  readonly allowedOrganizations?: readonly string[];
  readonly allowedOrganizationalUnits: readonly string[];
  readonly requiredExtensions: readonly string[];
  readonly allowedMetadataExtensions: readonly string[];
  readonly ocspEnabled?: boolean;
  readonly ocspCaCertificates?: string;
  readonly ocspServersOverride?: readonly string[];
  readonly ocspFailOpen?: boolean;
  readonly ocspQueryAllServers?: boolean;
  readonly ocspMaxRetries?: number;
}

/** Which client certificates a role accepts. */
export interface CertRoleSettings extends TokenSettings, Partial<Omit<CertRole, keyof TokenFields>> {
  readonly ocspThisUpdateMaxAge?: Duration;
}

/** Settings of the login with client certificates. */
export interface CertConfig {
  readonly disableBinding: boolean;
  readonly enableIdentityAliasMetadata: boolean;
  readonly enableMetadataOnFailures?: boolean;
  readonly ocspCacheSize: number;
  readonly roleCacheSize?: number;
}

/** Logins with the client certificate of the connection. The client needs `nodeTransport` with `certFile` and `keyFile`. */
export class CertAuth extends LoginArea {
  readonly config: Setting<CertConfig>;
  /** Trusted certificates and what they give. */
  readonly roles: Collection<CertRole, CertRoleSettings>;
  /** Revocation lists. */
  readonly crls: Collection<{ readonly serials: Readonly<Record<string, unknown>> }, { readonly crl?: string; readonly url?: string }>;

  constructor(vault: VaultConnection, mount = "cert") {
    super(vault, `auth/${mount}`);
    this.config = new Setting(vault, this.mount, "config");
    this.roles = new Collection(vault, this.mount, "certs");
    this.crls = new Collection(vault, this.mount, "crls");
  }

  /** Logs in with the certificate of the connection. `name` picks one role, otherwise the first one that fits counts. */
  login(credentials: { readonly name?: string | undefined } = {}, options?: CallOptions): Promise<AuthInfo> {
    return this.enter("login", credentials, options);
  }
}

// ---- Kubernetes -------------------------------------------------------------------------------------------------

/** The service account token of a pod and the role that accepts it. */
export interface KubernetesCredentials {
  readonly role: string;
  /** The service account token, from "/var/run/secrets/kubernetes.io/serviceaccount/token" inside a pod. */
  readonly jwt: string;
}

/** How the server reaches the cluster to check service accounts. */
export interface KubernetesConfig {
  readonly kubernetesHost: string;
  readonly kubernetesCaCert: string;
  readonly pemKeys: readonly string[];
  readonly issuer?: string;
  readonly disableIssValidation?: boolean;
  readonly disableLocalCaJwt: boolean;
  readonly useAnnotationsAsAliasMetadata?: boolean;
  readonly tokenReviewerJwtSet?: boolean;
}

/** Address and authority of the cluster. */
export interface KubernetesConfigSettings {
  readonly kubernetesHost: string;
  readonly kubernetesCaCert?: string;
  /** The token that the server uses to check others. */
  readonly tokenReviewerJwt?: string;
  readonly pemKeys?: readonly string[];
  readonly disableLocalCaJwt?: boolean;
  readonly useAnnotationsAsAliasMetadata?: boolean;
}

/** A stored role for pods. */
export interface KubernetesRole extends TokenFields {
  readonly boundServiceAccountNames: readonly string[];
  readonly boundServiceAccountNamespaces: readonly string[];
  readonly boundServiceAccountNamespaceSelector: string;
  readonly audience?: string;
  readonly aliasNameSource: "serviceaccount_uid" | "serviceaccount_name";
}

/** Which service accounts a role accepts. */
export interface KubernetesRoleSettings extends TokenSettings, Partial<Omit<KubernetesRole, keyof TokenFields>> {}

/** Logins of pods with their service account. */
export class KubernetesAuth extends LoginArea {
  readonly config: Setting<KubernetesConfig, KubernetesConfigSettings>;
  readonly roles: Collection<KubernetesRole, KubernetesRoleSettings>;

  constructor(vault: VaultConnection, mount = "kubernetes") {
    super(vault, `auth/${mount}`);
    this.config = new Setting(vault, this.mount, "config");
    this.roles = new Collection(vault, this.mount, "role");
  }

  login(credentials: KubernetesCredentials, options?: CallOptions): Promise<AuthInfo> {
    return this.enter("login", credentials, options);
  }
}
