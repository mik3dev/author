import { apiAudience, type DemoConfig } from './config.js';
import { decode, type LoginResult } from './oidc.js';

const TIMEOUT_MS = 10_000;

/** What the API said, and why it refused the token, when our own copy of the token tells. */
export interface ApiAnswer {
  status: number;
  challenge: string | null;
  body: string;
  why: string | undefined;
}

/** The API never says what is wrong with a token. Who holds the token can read it. */
function reasonOf(config: DemoConfig, login: LoginResult): string | undefined {
  const { aud, exp } = (decode(login.accessToken)?.claims ?? {}) as Record<string, unknown>;
  const audience = apiAudience(config);
  // First: a refresh does not change the audience.
  if (aud !== undefined && ![aud].flat().includes(audience)) {
    return `The token is not for this API: its audience is ${String(aud)}. In author, set “API audience” of this app to ${audience}. Then test the login again.`;
  }
  if (typeof exp === 'number' && exp * 1000 <= Date.now()) {
    const next =
      login.refreshToken === undefined ? 'Test the login again' : 'Press “Refresh token”';
    return `The access token has expired. ${next} to get a new one.`;
  }
  return undefined;
}

/** A real request over HTTP with the token in its header, as any other app would send it. */
export async function callApi(config: DemoConfig, login: LoginResult): Promise<ApiAnswer> {
  // To its own port, because the public address may not lead back here from inside a container.
  const res = await fetch(`http://127.0.0.1:${config.port}/api/hello`, {
    headers: { authorization: `Bearer ${login.accessToken}` },
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  return {
    status: res.status,
    challenge: res.headers.get('www-authenticate'),
    body: await res.text(),
    why: res.status === 401 ? reasonOf(config, login) : undefined,
  };
}
