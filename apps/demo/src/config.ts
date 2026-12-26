export interface DemoConfig {
  port: number;
  publicUrl: string;
  issuer: string;
  internalIssuerUrl: string;
  insecureHttp: boolean;
}

/** Injection token of the demo's config. */
export const DEMO_CONFIG = Symbol('DEMO_CONFIG');

/** What a token for the demo's own API has as its audience. */
export const apiAudience = ({ publicUrl }: Pick<DemoConfig, 'publicUrl'>): string =>
  `${publicUrl}/api`;

type Env = Readonly<Record<string, string | undefined>>;

const invalid = (name: string, why: string): never => {
  throw new Error(`invalid config: ${name} ${why}`);
};

function port(env: Env): number {
  const value = env.PORT ?? '3001';
  const n = /^[1-9][0-9]*$/.test(value) ? Number(value) : NaN;
  return n <= 65535 ? n : invalid('PORT', 'must be a port number.');
}

function insecureHttp(env: Env): boolean {
  const value = env.DEMO_INSECURE_HTTP ?? '0';
  if (value !== '0' && value !== '1') invalid('DEMO_INSECURE_HTTP', 'must be 0 or 1.');
  return value === '1';
}

/** A canonical origin: no path, trailing slash or query. */
function origin(name: string, value: string | undefined): URL {
  const url = value !== undefined && URL.canParse(value) ? new URL(value) : undefined;
  if (url && url.origin === value && /^https?:$/.test(url.protocol)) return url;
  return invalid(name, 'must be an origin such as https://id.example.com, with no path.');
}

/** An origin the demo sends secrets to: plain http only when somebody asked for it. */
function authorOrigin(name: string, value: string | undefined, insecure: boolean): string {
  const url = origin(name, value);
  if (url.protocol === 'https:' || insecure) return url.origin;
  return invalid(
    name,
    'is an http URL. Use https, or set DEMO_INSECURE_HTTP=1 for a local demo (never in production).',
  );
}

export function loadConfig(env: Env): DemoConfig {
  const insecure = insecureHttp(env);
  const issuer = authorOrigin('AUTHOR_ISSUER', env.AUTHOR_ISSUER, insecure);
  return {
    port: port(env),
    publicUrl: origin('DEMO_URL', env.DEMO_URL).origin,
    issuer,
    internalIssuerUrl: authorOrigin(
      'AUTHOR_INTERNAL_URL',
      env.AUTHOR_INTERNAL_URL ?? issuer,
      insecure,
    ),
    insecureHttp: insecure,
  };
}
