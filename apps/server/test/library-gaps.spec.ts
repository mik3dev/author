import { AuthenticationClientModule } from '@mik3dev/nestjs-auth';
import { describe, expect, it } from 'vitest';

// Each test pins a gap that the installed version still has. One that turns red after an upgrade
// means that the gap may be closed: then its test goes, with the workaround marked GAP(Gn) if there
// is one (docs/library-gaps.md).

const AUDIENCE = 'https://api.example';

describe('library gaps', () => {
  it('G8: the Nest modules take only one audience', () => {
    // The guards check their options when they start.
    const guard = { jwksUrl: 'https://issuer.example/jwks', issuer: 'https://issuer.example' };
    const list = [AUDIENCE, 'https://other.example'] as unknown as string;
    expect(() => AuthenticationClientModule.register({ ...guard, audience: list })).toThrow(
      'audience must be a non-empty string',
    );
    expect(() =>
      AuthenticationClientModule.register({ ...guard, audience: AUDIENCE }),
    ).not.toThrow();
  });
});
