import { Controller, Get, Header, Inject } from '@nestjs/common';
import { Public } from '@mik3dev/nestjs-auth';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { providerMetadata } from '../oauth/metadata.js';

/** The same document where OIDC Discovery and RFC 8414 look for it. */
@Public()
@Controller('.well-known')
export class DiscoveryController {
  constructor(@Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'issuer'>) {}

  // Like the JWKS of the library. It changes only when the server is updated or reconfigured.
  @Header('Cache-Control', 'public, max-age=300')
  @Get(['openid-configuration', 'oauth-authorization-server'])
  metadata(): Record<string, unknown> {
    return providerMetadata(this.config.issuer);
  }
}
