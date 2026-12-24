import type { Duration } from "./types.ts";

/** Kinds of keys for certificates. */
export type PkiKeyType = "rsa" | "ec" | "ed25519" | "ml-dsa" | (string & {});
/** How certificates come back. PEM by default. */
export type PkiFormat = "pem" | "pem_bundle" | "der" | "pkcs12_bundle" | "jks_bundle" | (string & {});

/** Which certificates a role may issue. */
export interface PkiRoleSettings {
  /** Names that certificates may have. See also `allowBareDomains`, `allowSubdomains` and `allowGlobDomains`. */
  readonly allowedDomains?: readonly string[];
  readonly allowedDomainsTemplate?: boolean;
  /** Allows the listed domains themselves. */
  readonly allowBareDomains?: boolean;
  readonly allowSubdomains?: boolean;
  /** Allows patterns such as "ftp*.example.com" in `allowedDomains`. */
  readonly allowGlobDomains?: boolean;
  readonly allowWildcardCertificates?: boolean;
  /** Allows every name. */
  readonly allowAnyName?: boolean;
  readonly allowLocalhost?: boolean;
  readonly allowIpSans?: boolean;
  /** OpenBao: networks that IP addresses have to be in. */
  readonly allowedIpSansCidr?: readonly string[];
  /** OpenBao: allows stars that come out of a template. */
  readonly allowGlobsInIdentityTemplates?: boolean;
  /** Allows the display name of the token that asks. */
  readonly allowTokenDisplayname?: boolean;
  readonly allowedUriSans?: readonly string[];
  readonly allowedUriSansTemplate?: boolean;
  /** Further names as "oid;UTF8:value". */
  readonly allowedOtherSans?: readonly string[];
  readonly allowedSerialNumbers?: readonly string[];
  readonly allowedUserIds?: readonly string[];
  readonly enforceHostnames?: boolean;
  readonly cnValidations?: readonly ("email" | "hostname" | "disabled")[];
  readonly requireCn?: boolean;
  /** Good for TLS servers. On by default. */
  readonly serverFlag?: boolean;
  /** Good for TLS clients. On by default. */
  readonly clientFlag?: boolean;
  readonly codeSigningFlag?: boolean;
  readonly emailProtectionFlag?: boolean;
  /** "any" lets a request bring any key. "rsa" by default. */
  readonly keyType?: PkiKeyType | "any";
  readonly keyBits?: number;
  readonly parameterSet?: string;
  readonly signatureBits?: number;
  readonly usePss?: boolean;
  readonly keyUsage?: readonly string[];
  readonly extKeyUsage?: readonly string[];
  readonly extKeyUsageOids?: readonly string[];
  readonly useCsrCommonName?: boolean;
  readonly useCsrSans?: boolean;
  readonly csrExtraNamesOids?: readonly string[];
  readonly serialNumberSource?: "json-csr" | "json";
  readonly organization?: readonly string[];
  readonly ou?: readonly string[];
  readonly country?: readonly string[];
  readonly province?: readonly string[];
  readonly locality?: readonly string[];
  readonly streetAddress?: readonly string[];
  readonly postalCode?: readonly string[];
  /** Gives each certificate a lease. */
  readonly generateLease?: boolean;
  /** Keeps certificates out of the storage. They cannot be listed or revoked by number then. */
  readonly noStore?: boolean;
  readonly policyIdentifiers?: readonly string[];
  readonly basicConstraintsValidForNonCa?: boolean;
  readonly notBeforeDuration?: Duration;
  readonly notAfter?: string;
  /** OpenBao: a fixed start, and how far requests may move start and end. */
  readonly notBefore?: string;
  readonly notBeforeBound?: string;
  readonly notAfterBound?: string;
  readonly ttl?: Duration;
  readonly maxTtl?: Duration;
  /** Name or id of the authority that signs. */
  readonly issuerRef?: string;
}

/** Settings that only some servers have. */
type PkiNewerField = "parameterSet" | "csrExtraNamesOids" | "serialNumberSource" | "allowedIpSansCidr" | "allowGlobsInIdentityTemplates" | "notBefore" | "notBeforeBound" | "notAfterBound";

/** A stored role. Durations are seconds. */
export type PkiRole = Readonly<Required<Omit<PkiRoleSettings, PkiNewerField | "notBeforeDuration" | "ttl" | "maxTtl">>> & Pick<PkiRoleSettings, PkiNewerField> & {
  readonly notBeforeDuration: number;
  readonly ttl: number;
  readonly maxTtl: number;
};

/** What a certificate should say. */
export interface PkiRequest {
  readonly commonName?: string;
  /** Further host names and mail addresses. */
  readonly altNames?: readonly string[];
  readonly ipSans?: readonly string[];
  readonly uriSans?: readonly string[];
  /** Further names as "oid;UTF8:value". */
  readonly otherSans?: readonly string[];
  readonly userIds?: readonly string[];
  readonly serialNumber?: string;
  readonly ttl?: Duration;
  /** A fixed end such as "2030-01-01T00:00:00Z" instead of `ttl`. */
  readonly notAfter?: string;
  readonly excludeCnFromSans?: boolean;
  readonly format?: PkiFormat;
  readonly privateKeyFormat?: "der" | "pkcs8" | (string & {});
  readonly removeRootsFromChain?: boolean;
  readonly pkcs12Password?: string;
  readonly pkcs12Encoder?: string;
  readonly jksPassword?: string;
  readonly jksPrivateKeyAlias?: string;
}

/** What to sign when no role checks the request. */
export interface PkiVerbatimRequest extends PkiRequest {
  readonly keyUsage?: readonly string[];
  readonly extKeyUsage?: readonly string[];
  readonly extKeyUsageOids?: readonly string[];
  readonly signatureBits?: number;
  readonly usePss?: boolean;
}

/** A signed certificate with its chain. */
export interface PkiSigned {
  readonly certificate: string;
  readonly issuingCa: string;
  readonly caChain?: readonly string[];
  readonly serialNumber: string;
  /** End of the certificate in Unix seconds. */
  readonly expiration: number;
  readonly authorityKeyId?: string;
}

/** A new certificate with its private key. The server does not store the key. */
export interface PkiCertificate extends PkiSigned {
  /** The only copy of the key. The server does not keep it. */
  readonly privateKey: string;
  readonly privateKeyType: string;
  readonly privateKeyParameterSet?: string;
  /** OpenBao: start in Unix seconds. */
  readonly notBefore?: number;
}

/** A certificate from the storage of the engine. */
export interface PkiStoredCertificate {
  readonly certificate: string;
  readonly caChain?: string;
  /** Unix seconds, or 0 while the certificate is good. */
  readonly revocationTime: number;
  readonly revocationTimeRfc3339?: string;
  readonly revocationReason?: number;
  readonly issuerId?: string;
  readonly authorityKeyId?: string;
}

/** Subject and names of a certificate authority. */
interface PkiAuthorityName {
  readonly commonName?: string;
  readonly altNames?: readonly string[];
  readonly ipSans?: readonly string[];
  readonly uriSans?: readonly string[];
  readonly otherSans?: readonly string[];
  readonly excludeCnFromSans?: boolean;
  readonly serialNumber?: string;
  readonly organization?: readonly string[];
  readonly ou?: readonly string[];
  readonly country?: readonly string[];
  readonly province?: readonly string[];
  readonly locality?: readonly string[];
  readonly streetAddress?: readonly string[];
  readonly postalCode?: readonly string[];
  readonly notBeforeDuration?: Duration;
  readonly notAfter?: string;
  readonly ttl?: Duration;
  readonly keyUsage?: readonly string[];
  readonly signatureBits?: number;
  readonly format?: PkiFormat;
  readonly privateKeyFormat?: "der" | "pkcs8" | (string & {});
  readonly pkcs12Password?: string;
  readonly pkcs12Encoder?: string;
  readonly jksPassword?: string;
}

/** Limits on the names that an authority may sign. */
interface PkiNameConstraints {
  /** Authorities that may follow below this one. -1 means no limit. */
  readonly maxPathLength?: number;
  readonly permittedDnsDomains?: readonly string[];
  readonly excludedDnsDomains?: readonly string[];
  readonly permittedIpRanges?: readonly string[];
  readonly excludedIpRanges?: readonly string[];
  readonly permittedEmailAddresses?: readonly string[];
  readonly excludedEmailAddresses?: readonly string[];
  readonly permittedUriDomains?: readonly string[];
  readonly excludedUriDomains?: readonly string[];
  readonly usePss?: boolean;
}

/** Kind and size of a new key. */
export interface PkiKeySettings {
  readonly keyType?: PkiKeyType;
  readonly keyBits?: number;
  readonly keyName?: string;
  readonly parameterSet?: string;
  readonly managedKeyName?: string;
  readonly managedKeyId?: string;
}

/** Name, life and key of a new root. */
export interface PkiRootSettings extends PkiAuthorityName, PkiNameConstraints, PkiKeySettings {
  readonly issuerName?: string;
  /** For the type "existing": the key to use. */
  readonly keyRef?: string;
  readonly jksPrivateKeyAlias?: string;
}

/** Name and key of a new intermediate. */
export interface PkiIntermediateSettings extends PkiAuthorityName, PkiKeySettings {
  readonly keyRef?: string;
  readonly addBasicConstraints?: boolean;
}

/** What the certificate of an intermediate says. */
export interface PkiSignIntermediateSettings extends PkiAuthorityName, PkiNameConstraints {
  /** Takes subject, names and extensions from the request. */
  readonly useCsrValues?: boolean;
  readonly issuerName?: string;
  readonly skid?: string;
  readonly enforceLeafNotAfterBehavior?: boolean;
}

/** A new root certificate. */
export interface PkiRoot {
  readonly certificate: string;
  readonly issuingCa: string;
  readonly expiration: number;
  readonly serialNumber: string;
  readonly issuerId: string;
  readonly issuerName: string;
  readonly keyId: string;
  readonly keyName: string;
  /** Only for the type "exported". */
  readonly privateKey?: string;
  readonly privateKeyType?: string;
  readonly privateKeyParameterSet?: string;
}

/** A request for an authority to sign. */
export interface PkiCsr {
  readonly csr: string;
  readonly keyId: string;
  readonly privateKey?: string;
  readonly privateKeyType?: string;
}

/** What an import brought in. */
export interface PkiImport {
  readonly importedIssuers: readonly string[] | null;
  readonly importedKeys: readonly string[] | null;
  readonly existingIssuers: readonly string[] | null;
  readonly existingKeys: readonly string[] | null;
  /** Key id by issuer id. */
  readonly mapping: Readonly<Record<string, string>>;
}

/** One authority of the engine. */
export interface PkiIssuer {
  readonly issuerId: string;
  readonly issuerName: string;
  readonly keyId: string;
  readonly certificate: string;
  readonly caChain: readonly string[];
  readonly manualChain: readonly string[] | null;
  /** What happens when a certificate would outlive its authority: "err", "truncate" or "permit". */
  readonly leafNotAfterBehavior: string;
  /** Comma separated, such as "read-only,issuing-certificates". */
  readonly usage: string;
  readonly issuingCertificates: readonly string[];
  readonly crlDistributionPoints: readonly string[];
  readonly deltaCrlDistributionPoints?: readonly string[];
  readonly ocspServers: readonly string[];
  readonly enableAiaUrlTemplating?: boolean;
  readonly revocationSignatureAlgorithm: string;
  readonly revoked: boolean;
  readonly revocationTime?: number;
  readonly revocationTimeRfc3339?: string;
}

/** What an authority may sign, and how. */
export interface PkiIssuerSettings {
  readonly issuerName?: string;
  readonly leafNotAfterBehavior?: "err" | "truncate" | "permit" | "always_enforce_err" | (string & {});
  readonly usage?: readonly ("read-only" | "issuing-certificates" | "crl-signing" | "ocsp-signing")[];
  readonly manualChain?: readonly string[];
  readonly issuingCertificates?: readonly string[];
  readonly crlDistributionPoints?: readonly string[];
  readonly deltaCrlDistributionPoints?: readonly string[];
  readonly ocspServers?: readonly string[];
  readonly enableAiaUrlTemplating?: boolean;
  readonly revocationSignatureAlgorithm?: string;
}

/** One authority in a list. */
export interface PkiIssuerSummary {
  readonly isDefault: boolean;
  readonly issuerName: string;
  readonly keyId: string;
  readonly serialNumber: string;
}

/** A stored key without its private part. */
export interface PkiKey {
  readonly keyId: string;
  readonly keyName: string;
  readonly keyType: string;
  readonly subjectKeyId?: string;
  readonly parameterSet?: string;
  readonly managedKeyId?: string;
  readonly managedKeyName?: string;
}

/** One key in a list. */
export interface PkiKeySummary {
  readonly isDefault: boolean;
  readonly keyName: string;
}

/** A new key. The private part is there when you asked for "exported". */
export interface PkiNewKey {
  readonly keyId: string;
  readonly keyName: string;
  readonly keyType: string;
  readonly privateKey?: string;
  readonly parameterSet?: string;
}

/** Addresses that go into every certificate. */
export interface PkiUrls {
  readonly issuingCertificates: readonly string[];
  readonly crlDistributionPoints: readonly string[];
  readonly deltaCrlDistributionPoints: readonly string[];
  readonly ocspServers: readonly string[];
  readonly enableTemplating: boolean;
}

/** How the lists of revoked certificates are built. */
export interface PkiCrl {
  /** How long a list is good, such as "72h". */
  readonly expiry: string;
  readonly disable: boolean;
  /** Builds the lists in the background before they end. */
  readonly autoRebuild: boolean;
  readonly autoRebuildGracePeriod: string;
  readonly enableDelta: boolean;
  readonly deltaRebuildInterval: string;
  readonly maxCrlEntries?: number;
  readonly ocspDisable: boolean;
  readonly ocspExpiry: string;
  readonly crossClusterRevocation?: boolean;
  readonly unifiedCrl?: boolean;
  readonly unifiedCrlOnExistingPaths?: boolean;
}

/** The public address of this mount, which ACME needs. */
export interface PkiCluster {
  /** Address of this mount on this cluster, such as "https://vault.example.com:8200/v1/pki". */
  readonly path: string;
  readonly aiaPath: string;
}

/** Settings for clients such as certbot. */
export interface PkiAcme {
  readonly enabled: boolean;
  readonly allowedRoles: readonly string[];
  readonly allowedIssuers: readonly string[];
  readonly allowRoleExtKeyUsage: boolean;
  readonly defaultDirectoryPolicy: string;
  readonly eabPolicy: "not-required" | "new-account-required" | "always-required" | (string & {});
  readonly dnsResolver: string;
  readonly challengePermittedIpRanges?: readonly string[] | null;
  readonly challengeExcludedIpRanges?: readonly string[] | null;
  /** Seconds. */
  readonly maxTtl?: number;
}

/** What to clean, and how long things stay after their end. */
export interface PkiTidy {
  readonly tidyCertStore?: boolean;
  readonly tidyRevokedCerts?: boolean;
  readonly tidyRevokedCertIssuerAssociations?: boolean;
  readonly tidyExpiredIssuers?: boolean;
  readonly tidyMoveLegacyCaBundle?: boolean;
  readonly tidyRevocationQueue?: boolean;
  readonly tidyCrossClusterRevokedCerts?: boolean;
  readonly tidyAcme?: boolean;
  readonly tidyCertMetadata?: boolean;
  readonly tidyCmpv2NonceStore?: boolean;
  /** 72 hours by default. */
  readonly safetyBuffer?: Duration;
  readonly issuerSafetyBuffer?: Duration;
  readonly revocationQueueSafetyBuffer?: Duration;
  readonly acmeAccountSafetyBuffer?: Duration;
  /** Wait between two certificates, such as "10ms". */
  readonly pauseDuration?: string;
}

interface PkiTidyFlags {
  readonly tidyCertStore: boolean;
  readonly tidyRevokedCerts: boolean;
  readonly tidyRevokedCertIssuerAssociations: boolean;
  readonly tidyExpiredIssuers: boolean;
  readonly tidyMoveLegacyCaBundle: boolean;
  readonly tidyRevocationQueue?: boolean;
  readonly tidyCrossClusterRevokedCerts?: boolean;
  readonly tidyAcme: boolean;
  readonly tidyCertMetadata?: boolean;
  readonly tidyCmpv2NonceStore?: boolean;
  readonly safetyBuffer: number;
  readonly issuerSafetyBuffer: number;
  readonly revocationQueueSafetyBuffer?: number;
  readonly acmeAccountSafetyBuffer: number;
  readonly pauseDuration: string;
}

/** When and what the engine cleans on its own. */
export interface PkiAutoTidy extends PkiTidyFlags {
  readonly enabled: boolean;
  readonly intervalDuration: number;
  readonly minStartupBackoffDuration?: number;
  readonly maxStartupBackoffDuration?: number;
  readonly maintainStoredCertificateCounts: boolean;
  readonly publishStoredCertificateCountMetrics: boolean;
}

/** What the last cleaning did. */
export interface PkiTidyStatus extends PkiTidyFlags {
  readonly state: "Inactive" | "Running" | "Finished" | "Error" | "Cancelling" | "Cancelled" | (string & {});
  readonly error: string | null;
  readonly message: string | null;
  readonly timeStarted: string | null;
  readonly timeFinished: string | null;
  readonly lastAutoTidyFinished?: string;
  readonly certStoreDeletedCount: number | null;
  readonly revokedCertDeletedCount: number | null;
  readonly missingIssuerCertCount: number | null;
  readonly currentCertStoreCount?: number | null;
  readonly currentRevokedCertCount?: number | null;
  readonly revocationQueueDeletedCount?: number | null;
  readonly crossRevokedCertDeletedCount?: number | null;
  readonly certMetadataDeletedCount?: number | null;
  readonly cmpv2NonceDeletedCount?: number | null;
  readonly totalAcmeAccountCount?: number | null;
  readonly acmeAccountDeletedCount?: number | null;
  readonly acmeAccountRevokedCount?: number | null;
  readonly acmeOrdersDeletedCount?: number | null;
  readonly internalBackendUuid?: string;
}

/** A key that binds an ACME account to this server. */
export interface PkiEab extends PkiEabSummary {
  /** Key id for the ACME client. */
  readonly id: string;
  /** HMAC key for the ACME client. */
  readonly key: string;
}

/** One ACME account key in a list. */
export interface PkiEabSummary {
  readonly acmeDirectory: string;
  readonly createdOn: string;
  readonly keyType: string;
}
