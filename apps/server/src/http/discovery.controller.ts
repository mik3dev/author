import { Controller, Get, Inject, Req, Res } from '@nestjs/common';
import { Public } from '@mik3dev/nestjs-auth';
import type { Request, Response } from 'express';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { providerMetadata } from '../oauth/metadata.js';
import { isForeignPage } from './cors.js';

/** The same document where OIDC Discovery and RFC 8414 look for it. */
@Public()
@Controller('.well-known')
export class DiscoveryController {
  constructor(@Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'issuer'>) {}

  @Get(['openid-configuration', 'oauth-authorization-server'])
  metadata(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Record<string, unknown> {
    // Like the JWKS of the library: it changes only when the server is updated or reconfigured. But
    // not for a page that may not read it: its app may be registered a moment later.
    if (!isForeignPage(req, res)) res.setHeader('Cache-Control', 'public, max-age=300');
    return providerMetadata(this.config.issuer);
  }
}
