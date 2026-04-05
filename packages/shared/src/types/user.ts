/** Org member record (sourced from Azure AD or Google Workspace directory) */
export interface OrgMember {
  id: string;
  org_id: string;
  email: string;
  display_name: string;
  roles: string[];
  department?: string;
  /** Whether this user has admin access to the KeyboardGuard dashboard */
  is_admin: boolean;
  created_at: string;
}

/** Organization record */
export interface Organization {
  id: string;
  name: string;
  domain: string;
  /** Azure AD tenant ID, if M365 */
  azure_tenant_id?: string;
  /** Google Workspace customer ID, if GWS */
  google_customer_id?: string;
  /** Ed25519 public key (base64) used to verify policy signatures */
  policy_public_key: string;
  created_at: string;
}

/** JWT claims included in API tokens */
export interface TokenClaims {
  sub: string;
  org_id: string;
  roles: string[];
  is_admin: boolean;
  iat: number;
  exp: number;
}
