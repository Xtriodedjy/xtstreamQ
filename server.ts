import 'dotenv/config';
import express, { type Request, type Response, type NextFunction } from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

interface FirebaseAppletConfig {
  projectId: string;
  firestoreDatabaseId?: string;
}

const firebaseConfigPath = path.resolve(__dirname, 'firebase-applet-config.json');
const firebaseAppletConfig: FirebaseAppletConfig = JSON.parse(
  fs.readFileSync(firebaseConfigPath, 'utf-8')
);

const FIREBASE_PROJECT_ID = firebaseAppletConfig.projectId;
const FIRESTORE_DATABASE_ID = firebaseAppletConfig.firestoreDatabaseId || '(default)';
const BOOTSTRAP_ADMIN_EMAIL = (process.env.BOOTSTRAP_ADMIN_EMAIL || 'xtriomazibuko@gmail.com').toLowerCase();

const adminApp = getApps().length
  ? getApp()
  : initializeApp({ projectId: FIREBASE_PROJECT_ID });
const adminAuth = getAuth(adminApp);

// Non-secret runtime RapidAPI endpoint mapping (persisted via Firestore settings/rapidapi_endpoints or env)
interface RapidApiEndpointConfig {
  rapidApiHost: string;
  searchPath: string;
  detailsPath: string;
  seriesPath: string;
  episodesPath: string;
  sourcesPath: string;
  searchQueryParam: string;
  searchHttpMethod: 'GET' | 'POST';
  searchBodyTemplate: string;
}

const runtimeApiConfig: RapidApiEndpointConfig = {
  rapidApiHost: process.env.RAPIDAPI_HOST?.trim() || '',
  searchPath: process.env.RAPIDAPI_SEARCH_PATH || '',
  detailsPath: process.env.RAPIDAPI_DETAILS_PATH || '',
  seriesPath: process.env.RAPIDAPI_SERIES_PATH || '',
  episodesPath: process.env.RAPIDAPI_EPISODES_PATH || '',
  sourcesPath: process.env.RAPIDAPI_SOURCES_PATH || '',
  searchQueryParam: process.env.RAPIDAPI_SEARCH_PARAM || 'query',
  searchHttpMethod: process.env.RAPIDAPI_SEARCH_METHOD === 'POST' ? 'POST' : 'GET',
  searchBodyTemplate: process.env.RAPIDAPI_SEARCH_BODY || '',
};

interface ApiDiagnosticLog {
  id: string;
  timestamp: string;
  endpoint: string;
  provider: string;
  status: number;
  latencyMs: number;
  cached: boolean;
  errorMessage?: string;
}

const apiLogs: ApiDiagnosticLog[] = [];
function recordApiLog(entry: ApiDiagnosticLog) {
  apiLogs.unshift(entry);
  if (apiLogs.length > 50) {
    apiLogs.pop();
  }
}

// TTL Cache (5 minutes) & Per-User Rate Limiting (30 req / 60s)
const CACHE_TTL_MS = 5 * 60 * 1000;
const responseCache = new Map<string, { data: unknown; expiresAt: number }>();
const rateLimitMap = new Map<string, { count: number; resetAt: number }>();

function checkRateLimit(uid: string): { allowed: boolean; retryAfterSec: number } {
  const now = Date.now();
  const current = rateLimitMap.get(uid);
  if (!current || current.resetAt <= now) {
    rateLimitMap.set(uid, { count: 1, resetAt: now + 60_000 });
    return { allowed: true, retryAfterSec: 0 };
  }
  if (current.count >= 30) {
    return { allowed: false, retryAfterSec: Math.ceil((current.resetAt - now) / 1000) };
  }
  current.count += 1;
  return { allowed: true, retryAfterSec: 0 };
}

function parseFirestoreValue(val: Record<string, unknown>): unknown {
  if ('stringValue' in val) return val.stringValue;
  if ('integerValue' in val) return Number(val.integerValue);
  if ('doubleValue' in val) return Number(val.doubleValue);
  if ('booleanValue' in val) return Boolean(val.booleanValue);
  if ('timestampValue' in val) return val.timestampValue;
  if ('nullValue' in val) return null;
  if ('arrayValue' in val) {
    const arr = (val.arrayValue as { values?: Record<string, unknown>[] })?.values || [];
    return arr.map(parseFirestoreValue);
  }
  if ('mapValue' in val) {
    const fields = (val.mapValue as { fields?: Record<string, Record<string, unknown>> })?.fields || {};
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(fields)) {
      out[k] = parseFirestoreValue(v);
    }
    return out;
  }
  return null;
}

async function fetchFirestoreDoc(
  collectionPath: string,
  docId: string,
  idToken: string
): Promise<Record<string, unknown> | null> {
  if (!/^[a-zA-Z0-9_-]+$/.test(docId)) {
    return null;
  }
  const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
    FIREBASE_PROJECT_ID
  )}/databases/${encodeURIComponent(
    FIRESTORE_DATABASE_ID
  )}/documents/${collectionPath}/${encodeURIComponent(docId)}`;

  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${idToken}` },
  });
  if (!res.ok) {
    return null;
  }
  const json = (await res.json()) as { fields?: Record<string, Record<string, unknown>> };
  if (!json.fields) return null;
  const parsed: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(json.fields)) {
    parsed[k] = parseFirestoreValue(v);
  }
  return parsed;
}

interface AuthenticatedUser {
  uid: string;
  email: string;
  emailVerified: boolean;
  isAdmin: boolean;
  membership: 'free' | 'premium';
  accountStatus: 'active' | 'suspended';
  subscriptionExpiry?: string;
  idToken: string;
}

interface AuthedRequest extends Request {
  authUser?: AuthenticatedUser;
}

async function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Authentication required. Missing Bearer token.' });
      return;
    }
    const idToken = authHeader.slice(7).trim();
    if (!idToken) {
      res.status(401).json({ error: 'Authentication required. Empty token.' });
      return;
    }
    const decoded = await adminAuth.verifyIdToken(idToken);
    const email = (decoded.email || '').toLowerCase();
    const emailVerified = Boolean(decoded.email_verified);

    const [userDoc, adminDoc] = await Promise.all([
      fetchFirestoreDoc('users', decoded.uid, idToken),
      fetchFirestoreDoc('admins', decoded.uid, idToken),
    ]);

    const accountStatus = (userDoc?.accountStatus as 'active' | 'suspended') || 'active';
    if (accountStatus === 'suspended') {
      res.status(403).json({ error: 'Account is suspended. Contact an administrator.' });
      return;
    }

    const isBootstrapAdmin = emailVerified && email === BOOTSTRAP_ADMIN_EMAIL;
    const isAdmin = isBootstrapAdmin || (emailVerified && adminDoc !== null);

    let membership: 'free' | 'premium' =
      userDoc?.membership === 'premium' ? 'premium' : 'free';
    const subscriptionExpiry =
      typeof userDoc?.subscriptionExpiry === 'string' ? userDoc.subscriptionExpiry : undefined;

    if (membership === 'premium' && subscriptionExpiry) {
      const expiryMs = Date.parse(subscriptionExpiry);
      if (!Number.isNaN(expiryMs) && expiryMs < Date.now()) {
        membership = 'free';
      }
    }

    req.authUser = {
      uid: decoded.uid,
      email,
      emailVerified,
      isAdmin,
      membership,
      accountStatus,
      subscriptionExpiry,
      idToken,
    };
    next();
  } catch (err) {
    res.status(401).json({
      error: 'Invalid or expired authentication token.',
      details: err instanceof Error ? err.message : 'Token verification failed',
    });
  }
}

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction) {
  if (!req.authUser?.isAdmin) {
    res.status(403).json({ error: 'Administrator privileges required.' });
    return;
  }
  next();
}

// SSRF-safe validation & normalization for RapidAPI Host and Path templates
function normalizeRapidApiHost(rawHost: string): string {
  let cleaned = rawHost.trim();
  if (!cleaned) return '';
  if (/^https?:\/\//i.test(cleaned)) {
    try {
      cleaned = new URL(cleaned).hostname;
    } catch {
      cleaned = cleaned.replace(/^https?:\/\//i, '');
    }
  }
  cleaned = cleaned.split('/')[0].split(':')[0].trim().toLowerCase();
  return cleaned;
}

function isValidRapidApiHost(host: string): boolean {
  const normalized = normalizeRapidApiHost(host);
  if (!normalized || normalized.length > 253) return false;
  if (!/^[a-zA-Z0-9.-]+$/.test(normalized)) return false;
  if (
    normalized === 'localhost' ||
    normalized.endsWith('.local') ||
    normalized.endsWith('.internal') ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(normalized)
  ) {
    return false;
  }
  return normalized.includes('.');
}

function sanitizeRelativeApiPath(rawPath: string): string | null {
  let trimmed = rawPath.trim();
  if (!trimmed) return null;
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      trimmed = `${parsed.pathname}${parsed.search}`;
    } catch {
      return null;
    }
  }
  if (!trimmed.startsWith('/')) {
    trimmed = `/${trimmed}`;
  }
  if (trimmed.includes('..') || trimmed.includes('@') || trimmed.includes('//') || /\s/.test(trimmed)) {
    return null;
  }
  if (!/^\/[a-zA-Z0-9/_.\-{}=&?%:]+$/.test(trimmed)) return null;
  return trimmed;
}

async function resolveEffectiveApiConfig(idToken: string): Promise<RapidApiEndpointConfig> {
  if (!runtimeApiConfig.searchPath || !runtimeApiConfig.rapidApiHost) {
    let stored = await fetchFirestoreDoc('settings', 'rapidapi_endpoints', idToken);
    if (!stored) {
      stored = await fetchFirestoreDoc('settings', 'apiConfig', idToken);
    }
    if (stored) {
      if (!runtimeApiConfig.rapidApiHost && typeof stored.rapidApiHost === 'string') {
        const host = normalizeRapidApiHost(stored.rapidApiHost);
        if (isValidRapidApiHost(host)) {
          runtimeApiConfig.rapidApiHost = host;
        }
      }
      if (!runtimeApiConfig.searchPath && typeof stored.rapidApiSearchPath === 'string') {
        runtimeApiConfig.searchPath = sanitizeRelativeApiPath(stored.rapidApiSearchPath) || '';
      }
      if (!runtimeApiConfig.detailsPath && typeof stored.rapidApiDetailsPath === 'string') {
        runtimeApiConfig.detailsPath = sanitizeRelativeApiPath(stored.rapidApiDetailsPath) || '';
      }
      if (!runtimeApiConfig.seriesPath && typeof stored.rapidApiSeriesPath === 'string') {
        runtimeApiConfig.seriesPath = sanitizeRelativeApiPath(stored.rapidApiSeriesPath) || '';
      }
      if (!runtimeApiConfig.episodesPath && typeof stored.rapidApiEpisodesPath === 'string') {
        runtimeApiConfig.episodesPath = sanitizeRelativeApiPath(stored.rapidApiEpisodesPath) || '';
      }
      if (!runtimeApiConfig.sourcesPath && typeof stored.rapidApiSourcesPath === 'string') {
        runtimeApiConfig.sourcesPath = sanitizeRelativeApiPath(stored.rapidApiSourcesPath) || '';
      }
      if (typeof stored.searchQueryParam === 'string' && /^[a-zA-Z0-9_]{1,40}$/.test(stored.searchQueryParam)) {
        runtimeApiConfig.searchQueryParam = stored.searchQueryParam;
      }
      if (stored.searchHttpMethod === 'POST' || stored.searchHttpMethod === 'GET') {
        runtimeApiConfig.searchHttpMethod = stored.searchHttpMethod;
      }
      if (typeof stored.searchBodyTemplate === 'string') {
        runtimeApiConfig.searchBodyTemplate = stored.searchBodyTemplate.slice(0, 1000);
      }
    }
  }
  const effectiveHost = normalizeRapidApiHost(process.env.RAPIDAPI_HOST?.trim() || runtimeApiConfig.rapidApiHost);
  if (effectiveHost === 'youtube138.p.rapidapi.com') {
    if (!runtimeApiConfig.searchPath) {
      runtimeApiConfig.searchPath = '/search/';
      runtimeApiConfig.searchQueryParam = 'q';
      runtimeApiConfig.searchHttpMethod = 'GET';
    } else if (runtimeApiConfig.searchPath === '/search/' && runtimeApiConfig.searchQueryParam === 'query') {
      runtimeApiConfig.searchQueryParam = 'q';
    }
    if (!runtimeApiConfig.detailsPath) {
      runtimeApiConfig.detailsPath = '/video/details/?id={id}';
    }
  }
  return {
    ...runtimeApiConfig,
    rapidApiHost: effectiveHost,
  };
}

async function fetchWithRetry(url: string, init: RequestInit, retries = 2): Promise<globalThis.Response> {
  let lastErr: unknown;
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      const resp = await fetch(url, {
        ...init,
        signal: AbortSignal.timeout(12_000),
      });
      if (resp.status === 429 || resp.status >= 500) {
        if (attempt < retries) {
          await new Promise((r) => setTimeout(r, 350 * (attempt + 1)));
          continue;
        }
      }
      return resp;
    } catch (err) {
      lastErr = err;
      if (attempt < retries) {
        await new Promise((r) => setTimeout(r, 350 * (attempt + 1)));
      }
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error('Upstream request failed');
}

function extractResultArray(rawJson: unknown): Record<string, unknown>[] {
  if (Array.isArray(rawJson)) {
    return rawJson as Record<string, unknown>[];
  }
  if (rawJson && typeof rawJson === 'object') {
    const obj = rawJson as Record<string, unknown>;
    const candidateKeys = [
      'results',
      'contents',
      'shows',
      'data',
      'titles',
      'movies',
      'videos',
      'items',
      'd',
      'Search',
      'result',
      'edges',
    ];
    for (const k of candidateKeys) {
      if (Array.isArray(obj[k])) {
        return obj[k] as Record<string, unknown>[];
      }
    }
    // Check 1 nested container level (e.g. { data: { results: [...] } } or { body: { contents: [...] } })
    const wrapperKeys = ['data', 'body', 'response', 'result', 'results'];
    for (const wk of wrapperKeys) {
      const nested = obj[wk];
      if (nested && typeof nested === 'object' && !Array.isArray(nested)) {
        const nestedObj = nested as Record<string, unknown>;
        for (const k of candidateKeys) {
          if (Array.isArray(nestedObj[k])) {
            return nestedObj[k] as Record<string, unknown>[];
          }
        }
      }
    }
  }
  return [];
}

function unwrapUpstreamRecord(raw: Record<string, unknown>): Record<string, unknown> {
  if (raw.video && typeof raw.video === 'object') {
    return raw.video as Record<string, unknown>;
  }
  if (raw.show && typeof raw.show === 'object') {
    return raw.show as Record<string, unknown>;
  }
  if (raw.movie && typeof raw.movie === 'object') {
    return raw.movie as Record<string, unknown>;
  }
  if (raw.node && typeof raw.node === 'object') {
    return raw.node as Record<string, unknown>;
  }
  return raw;
}

function extractTextField(val: unknown): string {
  if (typeof val === 'string') return val;
  if (Array.isArray(val)) {
    return val
      .map((part) => (typeof part === 'string' ? part : extractTextField((part as Record<string, unknown>)?.text)))
      .filter(Boolean)
      .join(' ');
  }
  if (val && typeof val === 'object') {
    const obj = val as Record<string, unknown>;
    if (typeof obj.text === 'string') return obj.text;
    if (typeof obj.plainText === 'string') return obj.plainText;
    if (Array.isArray(obj.runs)) return extractTextField(obj.runs);
  }
  return '';
}

function normalizeUpstreamItem(rawInput: Record<string, unknown>, providerName: string) {
  // Skip pure YouTube channel / shelf cards when no video/movie/show payload exists
  if (
    (rawInput.type === 'channel' || rawInput.type === 'shelf') &&
    !rawInput.video &&
    !rawInput.movie &&
    !rawInput.show
  ) {
    return null;
  }

  const raw = unwrapUpstreamRecord(rawInput);
  const titleObj = raw.titleText as { text?: string } | undefined;
  const title = String(
    raw.title ||
      raw.Title ||
      raw.name ||
      raw.l ||
      titleObj?.text ||
      raw.original_title ||
      raw.original_name ||
      'Untitled'
  );
  const id = String(
    raw.id ||
      raw.videoId ||
      raw.imdbId ||
      raw.imdbID ||
      raw.imdb_id ||
      raw.tmdbId ||
      raw.tmdb_id ||
      raw.movieId ||
      ''
  );
  const posterPath =
    typeof raw.poster_path === 'string'
      ? `https://image.tmdb.org/t/p/w500${raw.poster_path}`
      : '';
  const backdropPath =
    typeof raw.backdrop_path === 'string'
      ? `https://image.tmdb.org/t/p/w1280${raw.backdrop_path}`
      : '';

  const primaryImage = raw.primaryImage as { url?: string } | undefined;
  const imageObj = raw.image as { url?: string } | undefined;
  const imdbShortImg = raw.i as { imageUrl?: string } | undefined;
  const imageSet = raw.imageSet as
    | { verticalPoster?: { w480?: string; w360?: string }; horizontalBackdrop?: { w1080?: string; w720?: string } }
    | undefined;
  const thumbObj =
    raw.thumbnails && !Array.isArray(raw.thumbnails) && typeof raw.thumbnails === 'object'
      ? (raw.thumbnails as { high?: { url?: string }; medium?: { url?: string }; standard?: { url?: string } })
      : null;
  const thumbList = Array.isArray(raw.thumbnails)
    ? (raw.thumbnails as { url?: string }[])
    : Array.isArray(raw.thumbnail)
      ? (raw.thumbnail as { url?: string }[])
      : [];
  const bestThumb =
    (thumbList.length > 0 ? thumbList[thumbList.length - 1]?.url || thumbList[0]?.url || '' : '') ||
    thumbObj?.high?.url ||
    thumbObj?.standard?.url ||
    thumbObj?.medium?.url ||
    '';

  const posterUrl = String(
    raw.posterUrl ||
      raw.poster ||
      raw.Poster ||
      primaryImage?.url ||
      imageObj?.url ||
      imdbShortImg?.imageUrl ||
      imageSet?.verticalPoster?.w480 ||
      imageSet?.verticalPoster?.w360 ||
      posterPath ||
      bestThumb ||
      ''
  );
  const backdropUrl = String(
    raw.backdropUrl ||
      raw.backdrop ||
      imageSet?.horizontalBackdrop?.w1080 ||
      imageSet?.horizontalBackdrop?.w720 ||
      backdropPath ||
      bestThumb ||
      ''
  );

  const genresRaw = Array.isArray(raw.genres) ? raw.genres : [];
  const genres = genresRaw
    .map((g) =>
      typeof g === 'string'
        ? g
        : typeof g === 'object' && g && 'name' in g
          ? String((g as { name: unknown }).name)
          : ''
    )
    .filter(Boolean)
    .slice(0, 10);

  const releaseYearObj = raw.releaseYear as { year?: number } | undefined;
  const releaseDate = String(
    raw.release_date ||
      raw.first_air_date ||
      raw.releaseDate ||
      releaseYearObj?.year ||
      raw.releaseYear ||
      raw.publishedTimeText ||
      raw.Year ||
      raw.year ||
      raw.y ||
      ''
  );

  const rawRating =
    raw.vote_average ||
    raw.rating ||
    raw.imdbRating ||
    (raw.ratingsSummary as { aggregateRating?: number } | undefined)?.aggregateRating ||
    0;

  const isSeries =
    raw.showType === 'series' ||
    raw.media_type === 'tv' ||
    raw.Type === 'series' ||
    raw.q === 'TV series' ||
    Boolean(raw.first_air_date);

  const durationMinutes =
    Number(raw.runtime || raw.duration || 0) ||
    (typeof raw.lengthSeconds === 'number' && raw.lengthSeconds > 0
      ? Math.max(1, Math.round(raw.lengthSeconds / 60))
      : 0);

  const description =
    extractTextField(raw.overview) ||
    extractTextField(raw.description) ||
    extractTextField(raw.descriptionSnippet) ||
    extractTextField(raw.synopsis) ||
    extractTextField(raw.Plot) ||
    extractTextField((raw.plot as { plotText?: unknown } | undefined)?.plotText) ||
    '';

  return {
    externalId: id,
    title,
    description,
    posterUrl,
    backdropUrl,
    releaseDate,
    rating: Number(rawRating) || 0,
    duration: durationMinutes,
    mediaType: (isSeries ? 'series' : 'movie') as 'movie' | 'series',
    genres,
    provider: providerName,
    rawStreamingOptions: raw.streamingOptions || raw.streamingInfo || raw.sources || null,
  };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // Health Check
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'xtrio-movies-api' });
  });

  // Membership verification endpoint
  app.get('/api/membership/status', requireAuth, (req: AuthedRequest, res) => {
    const user = req.authUser!;
    res.json({
      uid: user.uid,
      email: user.email,
      isAdmin: user.isAdmin,
      membership: user.membership,
      accountStatus: user.accountStatus,
      subscriptionExpiry: user.subscriptionExpiry || null,
    });
  });

  // Admin: Inspect RapidAPI / TMDB integration configuration status (never returns secret keys!)
  app.get('/api/rapidapi/status', requireAuth, requireAdmin, async (req: AuthedRequest, res) => {
    const cfg = await resolveEffectiveApiConfig(req.authUser!.idToken);
    const rapidApiKeyConfigured = Boolean(process.env.RAPIDAPI_KEY?.trim());
    const tmdbConfigured = Boolean(process.env.TMDB_API_KEY?.trim());

    res.json({
      rapidApiKeyConfigured,
      rapidApiHostConfigured: Boolean(cfg.rapidApiHost && isValidRapidApiHost(cfg.rapidApiHost)),
      rapidApiHost: cfg.rapidApiHost || null,
      tmdbConfigured,
      endpointConfig: cfg,
      cacheEntries: responseCache.size,
      activeRateLimitBuckets: rateLimitMap.size,
      recentLogs: apiLogs,
    });
  });

  // Admin: Sync non-secret RapidAPI host & endpoint templates
  app.post('/api/admin/api-config', requireAuth, requireAdmin, (req, res) => {
    const body = req.body as Partial<RapidApiEndpointConfig>;
    if (typeof body.rapidApiHost === 'string') {
      const normalizedHost = normalizeRapidApiHost(body.rapidApiHost);
      if (normalizedHost === '') {
        runtimeApiConfig.rapidApiHost = '';
      } else if (!isValidRapidApiHost(normalizedHost)) {
        res.status(400).json({ error: 'Invalid RapidAPI hostname. Use a valid domain like youtube138.p.rapidapi.com.' });
        return;
      } else {
        runtimeApiConfig.rapidApiHost = normalizedHost;
      }
    }

    const fields: (keyof Omit<RapidApiEndpointConfig, 'rapidApiHost' | 'searchQueryParam' | 'searchHttpMethod' | 'searchBodyTemplate'>)[] = [
      'searchPath',
      'detailsPath',
      'seriesPath',
      'episodesPath',
      'sourcesPath',
    ];
    for (const f of fields) {
      if (typeof body[f] === 'string') {
        if (body[f]!.trim() === '') {
          runtimeApiConfig[f] = '';
        } else {
          const safe = sanitizeRelativeApiPath(body[f]!);
          if (!safe) {
            res.status(400).json({ error: `Invalid relative endpoint path for ${f}. Must start with "/".` });
            return;
          }
          runtimeApiConfig[f] = safe;
        }
      }
    }
    if (typeof body.searchQueryParam === 'string' && /^[a-zA-Z0-9_]{1,40}$/.test(body.searchQueryParam.trim())) {
      runtimeApiConfig.searchQueryParam = body.searchQueryParam.trim();
    }
    if (body.searchHttpMethod === 'POST' || body.searchHttpMethod === 'GET') {
      runtimeApiConfig.searchHttpMethod = body.searchHttpMethod;
    }
    if (typeof body.searchBodyTemplate === 'string') {
      runtimeApiConfig.searchBodyTemplate = body.searchBodyTemplate.slice(0, 1000);
    }
    responseCache.clear();
    res.json({ ok: true, endpointConfig: runtimeApiConfig });
  });

  // Admin: Live diagnostic test for any configured RapidAPI endpoint
  app.post('/api/rapidapi/test', requireAuth, requireAdmin, async (req: AuthedRequest, res) => {
    const cfg = await resolveEffectiveApiConfig(req.authUser!.idToken);
    const rapidKey = process.env.RAPIDAPI_KEY?.trim() || '';
    const rapidHost = cfg.rapidApiHost;

    if (!rapidKey) {
      res.status(400).json({
        code: 'MISSING_RAPIDAPI_KEY',
        error: 'RAPIDAPI_KEY is not set in server Secrets. Add RAPIDAPI_KEY in Settings → Secrets first.',
      });
      return;
    }
    if (!rapidHost || !isValidRapidApiHost(rapidHost)) {
      res.status(400).json({
        code: 'MISSING_RAPIDAPI_HOST',
        error: 'RAPIDAPI_HOST is missing or invalid. Enter your X-RapidAPI-Host hostname and save first.',
      });
      return;
    }

    const { testPath, httpMethod, queryParamName, queryParamValue, bodyTemplate } = req.body as {
      testPath?: string;
      httpMethod?: 'GET' | 'POST';
      queryParamName?: string;
      queryParamValue?: string;
      bodyTemplate?: string;
    };

    const safePath = sanitizeRelativeApiPath(testPath || cfg.searchPath);
    if (!safePath) {
      res.status(400).json({
        code: 'INVALID_PATH',
        error: 'Provide a valid relative Search Endpoint Path starting with "/" (e.g., /search/ or /channel/videos/).',
      });
      return;
    }

    const method = (httpMethod || cfg.searchHttpMethod) === 'POST' ? 'POST' : 'GET';
    const url = new URL(`https://${rapidHost}${safePath}`);
    const headers: Record<string, string> = {
      'x-rapidapi-key': rapidKey,
      'x-rapidapi-host': rapidHost,
      Accept: 'application/json',
    };
    const fetchInit: RequestInit = { method, headers };

    if (method === 'POST') {
      const tpl = (typeof bodyTemplate === 'string' ? bodyTemplate : cfg.searchBodyTemplate).trim();
      const escapedVal = JSON.stringify(queryParamValue || '').slice(1, -1);
      const rendered = tpl ? tpl.split('{{query}}').join(escapedVal) : JSON.stringify({ [queryParamName || 'q']: queryParamValue || '' });
      try {
        const parsedBody = JSON.parse(rendered);
        headers['Content-Type'] = 'application/json';
        fetchInit.body = JSON.stringify(parsedBody);
      } catch {
        res.status(400).json({
          code: 'INVALID_JSON_BODY',
          error: 'POST JSON Body Template is not valid JSON. Check syntax and quotes.',
        });
        return;
      }
    } else if (queryParamName && /^[a-zA-Z0-9_]{1,40}$/.test(queryParamName) && queryParamValue) {
      url.searchParams.set(queryParamName, queryParamValue);
    }

    const startedAt = Date.now();
    try {
      const upstream = await fetchWithRetry(url.toString(), fetchInit);
      const latencyMs = Date.now() - startedAt;
      const text = await upstream.text();
      let parsed: unknown = text;
      try {
        parsed = JSON.parse(text);
      } catch {
        // leave as text preview
      }

      const endpointWithQuery = `${method} ${url.pathname}${url.search}`;
      recordApiLog({
        id: `${Date.now()}`,
        timestamp: new Date().toISOString(),
        endpoint: endpointWithQuery,
        provider: rapidHost,
        status: upstream.status,
        latencyMs,
        cached: false,
        errorMessage: upstream.ok ? undefined : String(text).slice(0, 200),
      });

      res.status(upstream.ok ? 200 : upstream.status).json({
        ok: upstream.ok,
        status: upstream.status,
        latencyMs,
        host: rapidHost,
        method,
        endpoint: endpointWithQuery,
        normalizedPreview: upstream.ok
          ? extractResultArray(parsed)
              .map((i) => normalizeUpstreamItem(i, rapidHost))
              .filter((x): x is NonNullable<typeof x> => Boolean(x))
              .slice(0, 3)
          : [],
        rawSample: parsed,
      });
    } catch (err) {
      const latencyMs = Date.now() - startedAt;
      recordApiLog({
        id: `${Date.now()}`,
        timestamp: new Date().toISOString(),
        endpoint: `${method} ${safePath}`,
        provider: rapidHost,
        status: 502,
        latencyMs,
        cached: false,
        errorMessage: err instanceof Error ? err.message : 'Network error',
      });
      res.status(502).json({
        ok: false,
        error: err instanceof Error ? err.message : 'Failed to connect to RapidAPI upstream.',
      });
    }
  });

  // Search Movies / Series via configured RapidAPI endpoint or optional TMDB fallback
  app.post('/api/rapidapi/search', requireAuth, async (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const rl = checkRateLimit(user.uid);
    if (!rl.allowed) {
      res.setHeader('Retry-After', String(rl.retryAfterSec));
      res.status(429).json({ error: 'Rate limit exceeded. Please wait before searching again.' });
      return;
    }

    const { query, provider = 'auto', type = 'multi' } = req.body as {
      query?: string;
      provider?: 'auto' | 'rapidapi' | 'tmdb';
      type?: 'multi' | 'movie' | 'series';
    };

    const cleanQuery = typeof query === 'string' ? query.trim().slice(0, 120) : '';
    if (!cleanQuery) {
      res.status(400).json({ error: 'Search query is required.' });
      return;
    }

    const cfg = await resolveEffectiveApiConfig(user.idToken);
    const rapidKey = process.env.RAPIDAPI_KEY?.trim() || '';
    const rapidHost = cfg.rapidApiHost;
    const tmdbKey = process.env.TMDB_API_KEY?.trim() || '';

    const rapidReady = Boolean(rapidKey && rapidHost && isValidRapidApiHost(rapidHost) && cfg.searchPath);

    if (provider === 'rapidapi' && !rapidReady) {
      const missing: string[] = [];
      if (!rapidKey) missing.push('RAPIDAPI_KEY (in Settings → Secrets)');
      if (!rapidHost || !isValidRapidApiHost(rapidHost)) missing.push('RAPIDAPI_HOST (in Secrets or Admin → API Diagnostics)');
      if (!cfg.searchPath) missing.push('Search Endpoint Path (in Admin → API Diagnostics)');
      res.status(503).json({
        code: 'RAPIDAPI_NOT_CONFIGURED',
        error: `RapidAPI is missing: ${missing.join(', ')}.`,
      });
      return;
    }

    const useRapidApi = (provider === 'rapidapi' || provider === 'auto') && rapidReady;
    const cacheKey = `${
      useRapidApi
        ? `rapidapi:${rapidHost}:${cfg.searchHttpMethod}:${cfg.searchPath}:${cfg.searchQueryParam}:${cfg.searchBodyTemplate}`
        : 'tmdb'
    }:search:${type}:${cleanQuery.toLowerCase()}`;
    const cached = responseCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      recordApiLog({
        id: `${Date.now()}`,
        timestamp: new Date().toISOString(),
        endpoint: '/api/rapidapi/search',
        provider: useRapidApi ? rapidHost : 'tmdb',
        status: 200,
        latencyMs: 1,
        cached: true,
      });
      res.json({ cached: true, ...(cached.data as Record<string, unknown>) });
      return;
    }

    const startedAt = Date.now();
    try {
      if (useRapidApi) {
        const searchPath = sanitizeRelativeApiPath(cfg.searchPath);
        if (!searchPath) {
          res.status(400).json({ error: 'Configured RapidAPI searchPath is invalid.' });
          return;
        }
        const method = cfg.searchHttpMethod === 'POST' ? 'POST' : 'GET';
        const url = new URL(`https://${rapidHost}${searchPath}`);
        const headers: Record<string, string> = {
          'x-rapidapi-key': rapidKey,
          'x-rapidapi-host': rapidHost,
          Accept: 'application/json',
        };
        const fetchInit: RequestInit = { method, headers };

        if (method === 'POST') {
          const tpl = cfg.searchBodyTemplate.trim();
          const escapedVal = JSON.stringify(cleanQuery).slice(1, -1);
          const rendered = tpl
            ? tpl.split('{{query}}').join(escapedVal)
            : JSON.stringify({ [cfg.searchQueryParam || 'q']: cleanQuery });
          try {
            const parsedBody = JSON.parse(rendered);
            headers['Content-Type'] = 'application/json';
            fetchInit.body = JSON.stringify(parsedBody);
          } catch {
            res.status(400).json({ error: 'Configured POST JSON Body Template is invalid JSON.' });
            return;
          }
        } else {
          url.searchParams.set(cfg.searchQueryParam || 'query', cleanQuery);
        }

        const endpointUsed = `${method} ${url.pathname}${url.search}`;
        const upstream = await fetchWithRetry(url.toString(), fetchInit);

        const latencyMs = Date.now() - startedAt;
        if (!upstream.ok) {
          const text = await upstream.text();
          recordApiLog({
            id: `${Date.now()}`,
            timestamp: new Date().toISOString(),
            endpoint: endpointUsed,
            provider: rapidHost,
            status: upstream.status,
            latencyMs,
            cached: false,
            errorMessage: text.slice(0, 200),
          });
          res.status(upstream.status).json({
            error: `RapidAPI upstream (${rapidHost}) returned HTTP ${upstream.status}: ${text.slice(0, 160)}`,
            provider: rapidHost,
          });
          return;
        }

        const rawJson = await upstream.json();
        const rawList = extractResultArray(rawJson);
        const items = rawList
          .map((item) => normalizeUpstreamItem(item, rapidHost))
          .filter(
            (item): item is NonNullable<typeof item> =>
              Boolean(item && (item.externalId || item.title !== 'Untitled'))
          )
          .slice(0, 24);

        let metadataOnlyNotice: string | undefined;
        if (
          items.length === 0 &&
          searchPath.includes('/channel/') &&
          !cleanQuery.startsWith('UC')
        ) {
          metadataOnlyNotice =
            'POST /channel/videos/ expects a YouTube Channel ID (starting with "UC..."). Switch to GET /search/ (param: q) in API Diagnostics to search by movie or video title.';
        }

        const payload = {
          provider: rapidHost,
          endpointUsed,
          results: items,
          rawCount: items.length,
          ...(metadataOnlyNotice ? { metadataOnlyNotice } : {}),
        };
        if (items.length > 0) {
          responseCache.set(cacheKey, { data: payload, expiresAt: Date.now() + CACHE_TTL_MS });
        }
        recordApiLog({
          id: `${Date.now()}`,
          timestamp: new Date().toISOString(),
          endpoint: endpointUsed,
          provider: rapidHost,
          status: 200,
          latencyMs,
          cached: false,
        });
        res.json({ cached: false, ...payload });
        return;
      }

      if ((provider === 'tmdb' || provider === 'auto') && tmdbKey) {
        const tmdbPath =
          type === 'movie'
            ? '/3/search/movie'
            : type === 'series'
              ? '/3/search/tv'
              : '/3/search/multi';
        const url = new URL(`https://api.themoviedb.org${tmdbPath}`);
        url.searchParams.set('query', cleanQuery);
        url.searchParams.set('include_adult', 'false');

        const isBearer = tmdbKey.length > 40;
        if (!isBearer) {
          url.searchParams.set('api_key', tmdbKey);
        }

        const upstream = await fetchWithRetry(url.toString(), {
          headers: isBearer
            ? { Authorization: `Bearer ${tmdbKey}`, Accept: 'application/json' }
            : { Accept: 'application/json' },
        });
        const latencyMs = Date.now() - startedAt;
        if (!upstream.ok) {
          recordApiLog({
            id: `${Date.now()}`,
            timestamp: new Date().toISOString(),
            endpoint: tmdbPath,
            provider: 'tmdb',
            status: upstream.status,
            latencyMs,
            cached: false,
            errorMessage: `TMDB returned ${upstream.status}`,
          });
          res.status(upstream.status).json({ error: `TMDB returned HTTP ${upstream.status}` });
          return;
        }
        const rawJson = (await upstream.json()) as { results?: Record<string, unknown>[] };
        const items = (rawJson.results || [])
          .filter((r) => r.media_type !== 'person')
          .slice(0, 24)
          .map((item) => normalizeUpstreamItem(item, 'tmdb'));

        const payload = {
          provider: 'tmdb',
          endpointUsed: tmdbPath,
          results: items,
          rawCount: items.length,
          metadataOnlyNotice:
            'TMDB provides metadata and posters only; attach an authorized playback source in Admin → Streaming Sources.',
        };
        responseCache.set(cacheKey, { data: payload, expiresAt: Date.now() + CACHE_TTL_MS });
        recordApiLog({
          id: `${Date.now()}`,
          timestamp: new Date().toISOString(),
          endpoint: tmdbPath,
          provider: 'tmdb',
          status: 200,
          latencyMs,
          cached: false,
        });
        res.json({ cached: false, ...payload });
        return;
      }

      const missing: string[] = [];
      if (!rapidKey) missing.push('RAPIDAPI_KEY (AI Studio Settings → Secrets)');
      if (!rapidHost || !isValidRapidApiHost(rapidHost)) missing.push('RAPIDAPI_HOST');
      if (!cfg.searchPath) missing.push('Search Endpoint Path (Admin → API Diagnostics)');
      res.status(503).json({
        code: 'RAPIDAPI_NOT_CONFIGURED',
        error: `RapidAPI is not ready yet. Missing: ${missing.join(', ')}.`,
      });
    } catch (err) {
      const latencyMs = Date.now() - startedAt;
      recordApiLog({
        id: `${Date.now()}`,
        timestamp: new Date().toISOString(),
        endpoint: '/api/rapidapi/search',
        provider: useRapidApi ? rapidHost : 'tmdb',
        status: 502,
        latencyMs,
        cached: false,
        errorMessage: err instanceof Error ? err.message : 'Upstream error',
      });
      res.status(502).json({
        error: 'Failed to reach upstream provider.',
        details: err instanceof Error ? err.message : 'Unknown error',
      });
    }
  });

  // Generic configured RapidAPI action (details / series / episodes / sources)
  app.post('/api/rapidapi/fetch-endpoint', requireAuth, async (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const rl = checkRateLimit(user.uid);
    if (!rl.allowed) {
      res.setHeader('Retry-After', String(rl.retryAfterSec));
      res.status(429).json({ error: 'Rate limit exceeded.' });
      return;
    }

    const { endpointType, targetId, params = {} } = req.body as {
      endpointType: 'details' | 'series' | 'episodes' | 'sources';
      targetId?: string;
      params?: Record<string, string>;
    };

    if (endpointType === 'sources' && user.membership !== 'premium' && !user.isAdmin) {
      if (targetId && /^[a-zA-Z0-9_-]+$/.test(targetId)) {
        const movieDoc = await fetchFirestoreDoc('movies', targetId, user.idToken);
        if (movieDoc && movieDoc.membershipRequired === 'premium') {
          res.status(403).json({
            code: 'MEMBERSHIP_REQUIRED',
            error: 'Premium membership is required to access streaming sources for this title.',
          });
          return;
        }
      }
    }

    const cfg = await resolveEffectiveApiConfig(user.idToken);
    const rapidKey = process.env.RAPIDAPI_KEY?.trim() || '';
    const rapidHost = cfg.rapidApiHost;
    if (!rapidKey || !rapidHost || !isValidRapidApiHost(rapidHost)) {
      res.status(503).json({
        code: 'RAPIDAPI_NOT_CONFIGURED',
        error: 'RAPIDAPI_KEY (Secrets) and RAPIDAPI_HOST must be configured first.',
      });
      return;
    }

    const templateMap: Record<string, string> = {
      details: cfg.detailsPath,
      series: cfg.seriesPath,
      episodes: cfg.episodesPath,
      sources: cfg.sourcesPath,
    };
    const template = templateMap[endpointType];
    if (!template) {
      res.status(400).json({
        code: 'ENDPOINT_NOT_MAPPED',
        error: `No RapidAPI endpoint path configured for "${endpointType}". Configure it in Admin → API Diagnostics.`,
      });
      return;
    }

    const cleanId = typeof targetId === 'string' ? encodeURIComponent(targetId.trim()) : '';
    const resolvedPath = sanitizeRelativeApiPath(template.replace('{id}', cleanId));
    if (!resolvedPath) {
      res.status(400).json({ error: 'Resolved RapidAPI path failed validation.' });
      return;
    }

    const url = new URL(`https://${rapidHost}${resolvedPath}`);
    if (!template.includes('{id}') && typeof targetId === 'string' && targetId.trim() && !params.id) {
      url.searchParams.set('id', targetId.trim());
    }
    for (const [k, v] of Object.entries(params)) {
      if (/^[a-zA-Z0-9_]{1,40}$/.test(k) && typeof v === 'string' && v.length <= 120) {
        url.searchParams.set(k, v);
      }
    }

    const cacheKey = `rapidapi:${endpointType}:${url.pathname}${url.search}`;
    const cached = responseCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      res.json({ cached: true, data: cached.data });
      return;
    }

    const startedAt = Date.now();
    try {
      const upstream = await fetchWithRetry(url.toString(), {
        headers: {
          'x-rapidapi-key': rapidKey,
          'x-rapidapi-host': rapidHost,
          Accept: 'application/json',
        },
      });
      const latencyMs = Date.now() - startedAt;
      if (!upstream.ok) {
        recordApiLog({
          id: `${Date.now()}`,
          timestamp: new Date().toISOString(),
          endpoint: resolvedPath,
          provider: rapidHost,
          status: upstream.status,
          latencyMs,
          cached: false,
          errorMessage: `HTTP ${upstream.status}`,
        });
        res.status(upstream.status).json({ error: `RapidAPI returned HTTP ${upstream.status}` });
        return;
      }
      const data = await upstream.json();
      responseCache.set(cacheKey, { data, expiresAt: Date.now() + CACHE_TTL_MS });
      recordApiLog({
        id: `${Date.now()}`,
        timestamp: new Date().toISOString(),
        endpoint: resolvedPath,
        provider: rapidHost,
        status: 200,
        latencyMs,
        cached: false,
      });
      res.json({ cached: false, data });
    } catch (err) {
      recordApiLog({
        id: `${Date.now()}`,
        timestamp: new Date().toISOString(),
        endpoint: resolvedPath,
        provider: rapidHost,
        status: 502,
        latencyMs: Date.now() - startedAt,
        cached: false,
        errorMessage: err instanceof Error ? err.message : 'Network error',
      });
      res.status(502).json({ error: 'Upstream RapidAPI request failed.' });
    }
  });

  // Authorized Streaming Playback Resolution
  app.post('/api/stream/authorize', requireAuth, async (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const { contentId, contentType = 'movie' } = req.body as {
      contentId?: string;
      contentType?: 'movie' | 'episode';
    };

    if (!contentId || !/^[a-zA-Z0-9_-]+$/.test(contentId)) {
      res.status(400).json({ error: 'Valid contentId is required.' });
      return;
    }

    const collection = contentType === 'episode' ? 'episodes' : 'movies';
    const contentDoc = await fetchFirestoreDoc(collection, contentId, user.idToken);
    if (!contentDoc) {
      res.status(404).json({ error: 'Content item not found.' });
      return;
    }

    const requiredTier = contentDoc.membershipRequired === 'premium' ? 'premium' : 'free';
    if (requiredTier === 'premium' && user.membership !== 'premium' && !user.isAdmin) {
      res.status(403).json({
        code: 'MEMBERSHIP_REQUIRED',
        error: 'Premium membership is required to stream this title.',
        requiredTier: 'premium',
        currentTier: user.membership,
      });
      return;
    }

    const sourceIds = Array.isArray(contentDoc.sourceIds)
      ? (contentDoc.sourceIds as unknown[]).filter((s): s is string => typeof s === 'string')
      : [];

    const resolvedSources: Record<string, unknown>[] = [];
    for (const sid of sourceIds.slice(0, 10)) {
      const srcDoc = await fetchFirestoreDoc('streamingSources', sid, user.idToken);
      if (!srcDoc) continue;
      if (srcDoc.availability !== 'available') continue;
      if (srcDoc.membershipRequired === 'premium' && user.membership !== 'premium' && !user.isAdmin) {
        continue;
      }
      resolvedSources.push(srcDoc);
    }

    res.json({
      authorized: true,
      contentId,
      contentType,
      membershipTier: user.membership,
      sources: resolvedSources,
    });
  });

  // Admin: Normalize & validate imported movie/series payload
  app.post('/api/admin/import-movie', requireAuth, requireAdmin, (req, res) => {
    const raw = req.body as Record<string, unknown>;
    if (!raw || typeof raw.title !== 'string' || !raw.title.trim()) {
      res.status(400).json({ error: 'Title is required to import media.' });
      return;
    }
    const normalized = normalizeUpstreamItem(raw, String(raw.provider || 'rapidapi'));
    res.json({ ok: true, normalized });
  });

  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(3000, '0.0.0.0', () => {
    console.log('XTRIO MOVIES server running on http://0.0.0.0:3000');
  });
}

startServer().catch((err) => {
  console.error('Failed to start XTRIO MOVIES server:', err);
  process.exit(1);
});
