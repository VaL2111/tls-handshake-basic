import { Module } from '@nestjs/common';
import { CryptoModule } from '../crypto/crypto.module';
import { TlsSessionService } from './tls-session.service';
import { TlsGateway } from './tls.gateway';

@Module({
  imports: [CryptoModule],
  providers: [TlsSessionService, TlsGateway],
  exports: [TlsSessionService],
})
export class TlsModule {}
