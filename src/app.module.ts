import { Module } from '@nestjs/common';
import { CryptoModule } from './crypto/crypto.module';
import { TlsModule } from './tls/tls.module';

@Module({
  imports: [CryptoModule, TlsModule],
})
export class AppModule {}
