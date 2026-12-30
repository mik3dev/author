import { Controller, Get, Redirect } from '@nestjs/common';

@Controller('console')
export class HomeController {
  @Get()
  @Redirect('/console/apps', 303)
  home(): void {}
}
