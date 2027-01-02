import { timingSafeEqual } from 'node:crypto';
import { Inject, Injectable, Logger, type OnApplicationBootstrap } from '@nestjs/common';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { recordEvent } from '../audit/record.js';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { newOpaque, sha256Hex } from '../opaque.js';
import { passwordProblem } from '../users/passwords.js';
import { parseName } from '../users/parse-name.js';
import { parseEmail, UsersRepository } from '../users/users.repository.js';

export interface SetupForm {
  code: string | undefined;
  name: string | undefined;
  email: string | undefined;
  password: string | undefined;
}

export type SetupErrors = Partial<Record<keyof SetupForm, string>>;

export type SetupOutcome =
  { status: 'created' } | { status: 'closed' } | { status: 'invalid'; errors: SetupErrors };

const WRONG_CODE = 'That is not the setup code. It is in the server log.';
const EMAIL_TAKEN = 'Another user has this email. Enter a different one.';

// Hashes have one length, so the comparison takes the same time whatever was sent.
const sameSecret = (a: string, b: string): boolean =>
  timingSafeEqual(Buffer.from(sha256Hex(a)), Buffer.from(sha256Hex(b)));

/** The first admin, guarded by a code that only whoever reads the server log knows. */
@Injectable()
export class SetupService implements OnApplicationBootstrap {
  private readonly logger = new Logger('Setup');
  private code: string | undefined;

  constructor(
    private readonly users: UsersRepository,
    private readonly passwords: PasswordService,
    @Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'issuer'>,
  ) {}

  async onApplicationBootstrap(): Promise<void> {
    if (await this.users.hasAdmin()) return;
    this.code = newOpaque();
    this.logger.log(`No administrator yet. Open ${this.config.issuer}/setup and enter this code.`);
    // The one secret that is logged: it is how the operator receives it (spec §9).
    this.logger.log(`Setup code: ${this.code}`);
  }

  /** Whether there is still no admin. */
  async isOpen(): Promise<boolean> {
    if (!(await this.users.hasAdmin())) return true;
    this.code = undefined;
    return false;
  }

  async submit(form: SetupForm): Promise<SetupOutcome> {
    if (!(await this.isOpen())) return { status: 'closed' };
    if (this.code === undefined || !sameSecret(form.code ?? '', this.code)) {
      return { status: 'invalid', errors: { code: WRONG_CODE } };
    }
    const name = parseName(form.name);
    const email = parseEmail(form.email);
    const password = form.password ?? '';
    const problem = await passwordProblem(this.passwords, password);
    if (name === undefined || email === undefined || problem !== undefined) {
      return {
        status: 'invalid',
        errors: {
          ...(name === undefined && { name: 'Enter a name of at most 100 characters.' }),
          ...(email === undefined && { email: 'Enter an email address.' }),
          ...(problem !== undefined && { password: problem }),
        },
      };
    }
    return this.createAdmin({ name, email, passwordHash: await this.passwords.hash(password) });
  }

  private async createAdmin(input: {
    name: string;
    email: string;
    passwordHash: string;
  }): Promise<SetupOutcome> {
    const user = await this.users.createFirstAdmin(input, (client, { id }) =>
      recordEvent(client, { action: 'setup.completed', userId: id }),
    );
    if (user === 'duplicate') return { status: 'invalid', errors: { email: EMAIL_TAKEN } };
    this.code = undefined; // there is an admin now, this one or another
    if (user === 'exists') return { status: 'closed' };
    return { status: 'created' };
  }
}
