// Entry point: the language has to be known before any module builds its texts.
import { initI18n } from './i18n';

void initI18n().then(() => import('./main'));
