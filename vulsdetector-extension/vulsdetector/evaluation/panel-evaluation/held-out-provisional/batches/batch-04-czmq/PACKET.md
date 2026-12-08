# BATCH-04 — `zeromq/czmq` (25 Alerts — PROVISIONAL_PRE_CALIBRATION)

> [!CAUTION]
> **PROVISIONAL_PRE_CALIBRATION**: Do **NOT** start human annotation on this held-out batch until the 25-alert calibration pilot (`CAL-01`..`CAL-25`) completes and the final rubric/freeze manifest is approved.

- **Repository & Pinned Revision**: `zeromq/czmq` at `549762f7d003ed881d0c528ce097d0115ca90c2f` (`549762f`)
- **Quota Realization**: `25 / 25` (L2 unique families: `108`)
- **Build Context & Limitations**: CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).
- **Review Rubric & Options**: Classify every row as `true_alert`, `false_alarm`, or `insufficient_evidence` using [RUBRIC_AND_ADJUDICATION_PROTOCOL.md](../../../calibration-packet/RUBRIC_AND_ADJUDICATION_PROTOCOL.md). Never guess when caller/build invariants are missing.

---
## HLD-056 — `src/zhashx.c:1289` (`C`)
- **Enclosing Function**: `zhashx_test` | **Card SHA-256**: `72c7cad631d95e6b42c36be02f27c568e4327a5b5fd71ab6d4ca224a17e5f9fc`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-sprintf-unsafe` | `CWE-119` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-119: sprintf() writes without bounds. Use snprintf() with explicit size limit.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`, `#include "zhash_primes.inc"`

### Source Context (lines 1128-1377; `>` marks flagged lines 1289-1289)
```c
  1128 | void
  1129 | zhashx_test (bool verbose)
  1130 | {
  1131 |     printf (" * zhashx: ");
  1132 | 
  1133 |     //  @selftest
  1134 |     zhashx_t *hash = zhashx_new ();
  1135 |     assert (hash);
  1136 |     assert (zhashx_size (hash) == 0);
  1137 |     assert (zhashx_first (hash) == NULL);
  1138 |     assert (zhashx_cursor (hash) == NULL);
  1139 | 
  1140 |     //  Insert some items
  1141 |     int rc;
  1142 |     rc = zhashx_insert (hash, "DEADBEEF", "dead beef");
  1143 |     char *item = (char *) zhashx_first (hash);
  1144 |     assert (streq ((char *) zhashx_cursor (hash), "DEADBEEF"));
  1145 |     assert (streq (item, "dead beef"));
  1146 |     assert (rc == 0);
  1147 |     rc = zhashx_insert (hash, "ABADCAFE", "a bad cafe");
  1148 |     assert (rc == 0);
  1149 |     rc = zhashx_insert (hash, "C0DEDBAD", "coded bad");
  1150 |     assert (rc == 0);
  1151 |     rc = zhashx_insert (hash, "DEADF00D", "dead food");
  1152 |     assert (rc == 0);
  1153 |     assert (zhashx_size (hash) == 4);
  1154 | 
  1155 |     //  Look for existing items
  1156 |     item = (char *) zhashx_lookup (hash, "DEADBEEF");
  1157 |     assert (streq (item, "dead beef"));
  1158 |     item = (char *) zhashx_lookup (hash, "ABADCAFE");
  1159 |     assert (streq (item, "a bad cafe"));
  1160 |     item = (char *) zhashx_lookup (hash, "C0DEDBAD");
  1161 |     assert (streq (item, "coded bad"));
  1162 |     item = (char *) zhashx_lookup (hash, "DEADF00D");
  1163 |     assert (streq (item, "dead food"));
  1164 | 
  1165 |     //  Look for non-existent items
  1166 |     item = (char *) zhashx_lookup (hash, "foo");
  1167 |     assert (item == NULL);
  1168 | 
  1169 |     //  Try to insert duplicate items
  1170 |     rc = zhashx_insert (hash, "DEADBEEF", "foo");
  1171 |     assert (rc == -1);
  1172 |     item = (char *) zhashx_lookup (hash, "DEADBEEF");
  1173 |     assert (streq (item, "dead beef"));
  1174 | 
  1175 |     //  Some rename tests
  1176 | 
  1177 |     //  Valid rename, key is now LIVEBEEF
  1178 |     rc = zhashx_rename (hash, "DEADBEEF", "LIVEBEEF");
  1179 |     assert (rc == 0);
  1180 |     item = (char *) zhashx_lookup (hash, "LIVEBEEF");
  1181 |     assert (streq (item, "dead beef"));
  1182 | 
  1183 |     //  Trying to rename an unknown item to a non-existent key
  1184 |     rc = zhashx_rename (hash, "WHATBEEF", "NONESUCH");
  1185 |     assert (rc == -1);
  1186 | 
  1187 |     //  Trying to rename an unknown item to an existing key
  1188 |     rc = zhashx_rename (hash, "WHATBEEF", "LIVEBEEF");
  1189 |     assert (rc == -1);
  1190 |     item = (char *) zhashx_lookup (hash, "LIVEBEEF");
  1191 |     assert (streq (item, "dead beef"));
  1192 | 
  1193 |     //  Trying to rename an existing item to another existing item
  1194 |     rc = zhashx_rename (hash, "LIVEBEEF", "ABADCAFE");
  1195 |     assert (rc == -1);
  1196 |     item = (char *) zhashx_lookup (hash, "LIVEBEEF");
  1197 |     assert (streq (item, "dead beef"));
  1198 |     item = (char *) zhashx_lookup (hash, "ABADCAFE");
  1199 |     assert (streq (item, "a bad cafe"));
  1200 | 
  1201 |     //  Test keys method
  1202 |     zlistx_t *keys = zhashx_keys (hash);
  1203 |     assert (zlistx_size (keys) == 4);
  1204 |     zlistx_destroy (&keys);
  1205 | 
  1206 |     zlistx_t *values = zhashx_values (hash);
  1207 |     assert (zlistx_size (values) == 4);
  1208 |     zlistx_destroy (&values);
  1209 | 
  1210 |     //  Test dup method
  1211 |     zhashx_t *copy = zhashx_dup (hash);
  1212 |     assert (zhashx_size (copy) == 4);
  1213 |     item = (char *) zhashx_lookup (copy, "LIVEBEEF");
  1214 |     assert (item);
  1215 |     assert (streq (item, "dead beef"));
  1216 |     zhashx_destroy (&copy);
  1217 | 
  1218 |     //  Test pack/unpack methods
  1219 |     zframe_t *frame = zhashx_pack (hash);
  1220 |     copy = zhashx_unpack (frame);
  1221 |     zframe_destroy (&frame);
  1222 |     assert (zhashx_size (copy) == 4);
  1223 |     item = (char *) zhashx_lookup (copy, "LIVEBEEF");
  1224 |     assert (item);
  1225 |     assert (streq (item, "dead beef"));
  1226 |     zhashx_destroy (&copy);
  1227 | 
  1228 | #ifdef CZMQ_BUILD_DRAFT_API
  1229 |     //  Test own pack/unpack methods
  1230 |     zhashx_t *own_hash = zhashx_new ();
  1231 |     zhashx_set_destructor (own_hash, s_test_destroy_int);
  1232 |     assert (own_hash);
  1233 |     int *val1 = (int *) zmalloc (sizeof (int));
  1234 |     int *val2 = (int *) zmalloc (sizeof (int));
  1235 |     *val1 = 25;
  1236 |     *val2 = 100;
  1237 |     zhashx_insert (own_hash, "val1", val1);
  1238 |     zhashx_insert (own_hash, "val2", val2);
  1239 |     frame = zhashx_pack_own (own_hash, s_test_serialize_int);
  1240 |     copy = zhashx_unpack_own (frame, s_test_deserialize_int);
  1241 |     zhashx_set_destructor (copy, s_test_destroy_int);
  1242 |     zframe_destroy (&frame);
  1243 |     assert (zhashx_size (copy) == 2);
  1244 |     assert (*((int *) zhashx_lookup (copy, "val1")) == 25);
  1245 |     assert (*((int *) zhashx_lookup (copy, "val2")) == 100);
  1246 |     zhashx_destroy (&copy);
  1247 |     zhashx_destroy (&own_hash);
  1248 | #endif // CZMQ_BUILD_DRAFT_API
  1249 | 
  1250 |     //  Test save and load
  1251 |     zhashx_comment (hash, "This is a test file");
  1252 |     zhashx_comment (hash, "Created by %s", "czmq_selftest");
  1253 |     zhashx_save (hash, "src/selftest-rw/zhashx-test");
  1254 |     copy = zhashx_new ();
  1255 |     assert (copy);
  1256 |     zhashx_load (copy, "src/selftest-rw/zhashx-test");
  1257 |     item = (char *) zhashx_lookup (copy, "LIVEBEEF");
  1258 |     assert (item);
  1259 |     assert (streq (item, "dead beef"));
  1260 |     zhashx_destroy (&copy);
  1261 |     zsys_file_delete ("src/selftest-rw/zhashx-test");
  1262 | 
  1263 |     //  Delete a item
  1264 |     zhashx_delete (hash, "LIVEBEEF");
  1265 |     item = (char *) zhashx_lookup (hash, "LIVEBEEF");
  1266 |     assert (item == NULL);
  1267 |     assert (zhashx_size (hash) == 3);
  1268 | 
  1269 |     //  Check that the queue is robust against random usage
  1270 |     struct {
  1271 |         char name [100];
  1272 |         bool exists;
  1273 |     } testset [200];
  1274 |     memset (testset, 0, sizeof (testset));
  1275 |     int testmax = 200, testnbr, iteration;
  1276 | 
  1277 |     srandom ((unsigned) time (NULL));
  1278 |     for (iteration = 0; iteration < 25000; iteration++) {
  1279 |         testnbr = randof (testmax);
  1280 |         assert (testnbr != testmax);
  1281 |         assert (testnbr < testmax);
  1282 |         if (testset [testnbr].exists) {
  1283 |             item = (char *) zhashx_lookup (hash, testset [testnbr].name);
  1284 |             assert (item);
  1285 |             zhashx_delete (hash, testset [testnbr].name);
  1286 |             testset [testnbr].exists = false;
  1287 |         }
  1288 |         else {
> 1289 |             sprintf (testset [testnbr].name, "%x-%x", rand (), rand ());
  1290 |             if (zhashx_insert (hash, testset [testnbr].name, "") == 0)
  1291 |                 testset [testnbr].exists = true;
  1292 |         }
  1293 |     }
  1294 |     //  Test 10K lookups
  1295 |     for (iteration = 0; iteration < 10000; iteration++)
  1296 |         item = (char *) zhashx_lookup (hash, "DEADBEEFABADCAFE");
  1297 | 
  1298 |     //  Destructor should be safe to call twice
  1299 |     zhashx_destroy (&hash);
  1300 |     zhashx_destroy (&hash);
  1301 |     assert (hash == NULL);
  1302 | 
  1303 |     //  Test randof() limits - should be within (0..testmax)
  1304 |     //  and randomness distribution - should not have (many) zero-counts
  1305 |     //  If there are - maybe the ZSYS_RANDOF_MAX is too big for this platform
  1306 |     //  Note: This test can take a while on systems with weak floating point HW
  1307 |     testmax = 999;
  1308 |     size_t rndcnt[999];
  1309 |     assert ((sizeof (rndcnt)/sizeof(rndcnt[0])) == testmax);
  1310 |     memset (rndcnt, 0, sizeof (rndcnt));
  1311 |     for (iteration = 0; iteration < 10000000; iteration++) {
  1312 |         testnbr = randof (testmax);
  1313 |         assert (testnbr != testmax);
  1314 |         assert (testnbr < testmax);
  1315 |         assert (testnbr >= 0);
  1316 |         rndcnt[testnbr]++;
  1317 |     }
  1318 |     int rndmisses = 0;
  1319 |     for (iteration = 0; iteration < testmax; iteration++) {
  1320 |         if (rndcnt[iteration] == 0) {
  1321 |             zsys_warning("zhashx_test() : random distribution fault : got 0 hits for %d/%d",
  1322 |                 iteration, testmax);
  1323 |             rndmisses++;
  1324 |         }
  1325 |     }
  1326 |     //  Too many misses are suspicious... we can lose half the entries
  1327 |     //  for each bit not used in the assumed ZSYS_RANDOF_MAX...
  1328 |     assert ( (rndmisses < (testmax / 3 )) );
  1329 | 
  1330 |     //  Test destructor; automatically copies and frees string values
  1331 |     hash = zhashx_new ();
  1332 |     assert (hash);
  1333 |     zhashx_set_destructor (hash, (zhashx_destructor_fn *) zstr_free);
  1334 |     zhashx_set_duplicator (hash, (zhashx_duplicator_fn *) strdup);
  1335 |     char value [255];
  1336 |     strcpy (value, "This is a string");
  1337 |     rc = zhashx_insert (hash, "key1", value);
  1338 |     assert (rc == 0);
  1339 |     strcpy (value, "Ring a ding ding");
  1340 |     rc = zhashx_insert (hash, "key2", value);
  1341 |     assert (rc == 0);
  1342 |     assert (streq ((char *) zhashx_lookup (hash, "key1"), "This is a string"));
  1343 |     assert (streq ((char *) zhashx_lookup (hash, "key2"), "Ring a ding ding"));
  1344 |     zhashx_destroy (&hash);
  1345 | 
  1346 |     //  Test purger and shrinker: no data should end up unreferenced in valgrind
  1347 |     hash = zhashx_new ();
  1348 |     assert (hash);
  1349 |     zhashx_set_destructor (hash, (zhashx_destructor_fn *) zstr_free);
  1350 |     zhashx_set_duplicator (hash, (zhashx_duplicator_fn *) strdup);
  1351 |     char valuep [255];
  1352 |     strcpy (valuep, "This is a string");
  1353 |     rc = zhashx_insert (hash, "key1", valuep);
  1354 |     assert (rc == 0);
  1355 |     strcpy (valuep, "Ring a ding ding");
  1356 |     rc = zhashx_insert (hash, "key2", valuep);
  1357 |     assert (rc == 0);
  1358 |     strcpy (valuep, "Cartahena delenda est");
  1359 |     rc = zhashx_insert (hash, "key3", valuep);
  1360 |     assert (rc == 0);
  1361 |     strcpy (valuep, "So say we all!");
  1362 |     rc = zhashx_insert (hash, "key4", valuep);
  1363 |     assert (rc == 0);
  1364 |     assert (streq ((char *) zhashx_lookup (hash, "key1"), "This is a string"));
  1365 |     assert (streq ((char *) zhashx_lookup (hash, "key2"), "Ring a ding ding"));
  1366 |     assert (streq ((char *) zhashx_lookup (hash, "key3"), "Cartahena delenda est"));
  1367 |     assert (streq ((char *) zhashx_lookup (hash, "key4"), "So say we all!"));
  1368 |     zhashx_purge (hash);
  1369 |     zhashx_destroy (&hash);
  1370 | 
  1371 | #if defined (__WINDOWS__)
  1372 |     zsys_shutdown();
  1373 | #endif
  1374 |     //  @end
  1375 | 
  1376 |     printf ("OK\n");
  1377 | }
```

### Referenced Macro / Sibling Context
- Declaration `streq` (`bindings/qml/src/QmlZchunk.cpp:117`):
```c
bool QmlZchunk::streq (const QString &string) {
    return zchunk_streq (self, string.toUtf8().data());
};

///
//  Transform zchunk into a zframe that can be sent in a message.
QmlZframe *QmlZchunk::pack () {
    QmlZframe *retQ_ = new QmlZframe ();
```

---
## HLD-057 — `src/zframe.c:346-349` (`C`)
- **Enclosing Function**: `zframe_strdup` | **Card SHA-256**: `cad3bc55881144891cc4af17169f79ee5b91bd1b109cef541be80786ca6d76b5`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-476-malloc-deref-index` | `CWE-476` (`null-dereference`) | severity `ERROR`
- **Scanner Message**: CWE-476: malloc() result dereferenced via array index [] without NULL check.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`

### Source Context (lines 339-351; `>` marks flagged lines 346-349)
```c
   339 | char *
   340 | zframe_strdup (zframe_t *self)
   341 | {
   342 |     assert (self);
   343 |     assert (zframe_is (self));
   344 | 
   345 |     size_t size = zframe_size (self);
>  346 |     char *string = (char *) malloc (size + 1);
>  347 |     assert (string);
>  348 |     memcpy (string, zframe_data (self), size);
>  349 |     string [size] = 0;
   350 |     return string;
   351 | }
```

---
## HLD-058 — `src/zhttp_server.c:264` (`C`)
- **Enclosing Function**: `s_handle_request` | **Card SHA-256**: `2f9094621acef777f0c13acd51761854e14d8079e9f5d05bc90851f0d386bfb0`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-190-malloc-addition` | `CWE-190` (`allocation-arithmetic`) | severity `WARNING`
- **Scanner Message**: CWE-190: Addition in allocation size may overflow --- particularly with attacker-controlled length values.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`, `#include <microhttpd.h>`

### Source Context (lines 214-288; `>` marks flagged lines 264-264)
```c
   214 | static int
   215 | s_handle_request (
   216 |         server_actor_t *self,
   217 |         struct MHD_Connection *connection,
   218 |         const char *path,
   219 |         const char *method,
   220 |         const char *version,
   221 |         const char *upload_data,
   222 |         size_t *upload_data_size,
   223 |         request_t **request_p) {
   224 |     assert (self);
   225 | 
   226 |     request_t *request = *request_p;
   227 | 
   228 |     if (request && request->suspended)
   229 |         return MHD_YES;
   230 | 
   231 |     if (request == NULL) {
   232 |         request = request_new ();
   233 |         *request_p = request;
   234 | 
   235 |         // Get the headers
   236 |         MHD_get_connection_values (connection,
   237 |                 MHD_HEADER_KIND, (MHD_KeyValueIterator) s_request_add_header, request->headers);
   238 | 
   239 |         // Request with post data, next calls will provide the data
   240 |         if (zhash_lookup (request->headers, "Content-Length") ||
   241 |             zhash_lookup (request->headers, "Transfer-Encoding")) {
   242 | 
   243 |             // TODO: check if POST_DATA is on MHD_POSTDATA_KIND
   244 | 
   245 |             return MHD_YES;
   246 |         }
   247 | 
   248 |         // Suspending the connection until response is ready
   249 |         zlistx_add_end (self->pending_connections, connection);
   250 |         request->suspended = true;
   251 | 
   252 |         zsock_bsend (self->backend, "psSpp", connection, method, path, request->headers, NULL);
   253 |         request->headers = NULL;
   254 | 
   255 |         return MHD_YES;
   256 |     }
   257 | 
   258 |     // Append additional data
   259 |     if (*upload_data_size != 0) {
   260 |         size_t offset = 0;
   261 | 
   262 |         if (request->content == NULL) {
   263 |             request->content_length = *upload_data_size;
>  264 |             request->content = (char*) malloc (request->content_length + 1);
   265 |         } else {
   266 |             offset = request->content_length;
   267 |             request->content_length += *upload_data_size;
   268 |             request->content = (char *) realloc (request->content, request->content_length + 1);
   269 |         }
   270 | 
   271 |         memcpy (request->content + offset, upload_data, *upload_data_size);
   272 |         request->content[request->content_length] = '\0';
   273 |         *upload_data_size = 0;
   274 | 
   275 |         return MHD_YES;
   276 |     }
   277 | 
   278 |     // Suspending the connection until response is ready
   279 |     zlistx_add_end (self->pending_connections, connection);
   280 |     request->suspended = true;
   281 | 
   282 |     zsock_bsend (self->backend, "psSpp",
   283 |             connection, method, path, request->headers, request->content);
   284 |     request->content = NULL;
   285 |     request->headers = NULL;
   286 | 
   287 |     return MHD_YES;
   288 | }
```

---
## HLD-059 — `src/zsock.c:1622` (`C`)
- **Enclosing Function**: `zsock_brecv` | **Card SHA-256**: `a335ca49e197d279e49f17eb27b303dd8503865b88a3cbe1716eed0f7fbf191f`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-190-malloc-addition` | `CWE-190` (`allocation-arithmetic`) | severity `WARNING`
- **Scanner Message**: CWE-190: Addition in allocation size may overflow --- particularly with attacker-controlled length values.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`, `#include "zsock_option.inc"`

### Source Context (lines 1531-1683; `>` marks flagged lines 1622-1622)
```c
  1531 | int
  1532 | zsock_brecv (void *selfish, const char *picture, ...)
  1533 | {
  1534 |     assert (selfish);           //  Kind of self
  1535 |     assert (picture);
  1536 | 
  1537 |     zmq_msg_t msg;
  1538 |     zmq_msg_init (&msg);
  1539 |     if (zmq_msg_recv (&msg, zsock_resolve (selfish), 0) == -1)
  1540 |         return -1;              //  Interrupted
  1541 | 
  1542 |     //  If we don't have a string cache, create one now with arbitrary
  1543 |     //  value; this will grow if needed. Do not use an initial size less
  1544 |     //  than 256, or cache expansion will not work properly.
  1545 |     zsock_t *self = (zsock_t *) selfish;
  1546 |     if (zactor_is (selfish))
  1547 |         self = zactor_sock ((zactor_t *) selfish);
  1548 | 
  1549 |     if (!self->cache) {
  1550 |         self->cache = (char *) malloc (512);
  1551 |         self->cache_size = 512;
  1552 |     }
  1553 |     //  Last received strings are cached per socket
  1554 |     uint cache_used = 0;
  1555 |     byte *needle = (byte *) zmq_msg_data (&msg);
  1556 |     byte *ceiling = needle + zmq_msg_size (&msg);
  1557 | 
  1558 |     //  If selfish is zsock get routing id from msg
  1559 | #if defined ZMQ_SERVER
  1560 |     if (zsock_is (selfish) && zsock_type (self) == ZMQ_SERVER)
  1561 |         zsock_set_routing_id (self, zmq_msg_routing_id (&msg));
  1562 | #endif
  1563 | 
  1564 |     va_list argptr;
  1565 |     va_start (argptr, picture);
  1566 |     const char *picptr = picture;
  1567 |     while (*picptr) {
  1568 |         if (*picptr == '1') {
  1569 |             uint8_t *number1_p = va_arg (argptr, uint8_t *);
  1570 |             GET_NUMBER1 (*number1_p);
  1571 |         }
  1572 |         else
  1573 |         if (*picptr == '2') {
  1574 |             uint16_t *number2_p = va_arg (argptr, uint16_t *);
  1575 |             GET_NUMBER2 (*number2_p);
  1576 |         }
  1577 |         else
  1578 |         if (*picptr == '4') {
  1579 |             uint32_t *number4_p = va_arg (argptr, uint32_t *);
  1580 |             GET_NUMBER4 (*number4_p);
  1581 |         }
  1582 |         else
  1583 |         if (*picptr == '8') {
  1584 |             uint64_t *number8_p = va_arg (argptr, uint64_t *);
  1585 |             GET_NUMBER8 (*number8_p);
  1586 |         }
  1587 |         else
  1588 |         if (*picptr == 'p') {
  1589 |             void **pointer_p = va_arg (argptr, void **);
  1590 |             memcpy (pointer_p, needle, sizeof (void *));
  1591 |             needle += sizeof (void *);
  1592 |         }
  1593 |         else
  1594 |         if (*picptr == 's') {
  1595 |             char **string_p = va_arg (argptr, char **);
  1596 |             uint string_size;
  1597 |             GET_NUMBER1 (string_size);
  1598 |             if (needle + string_size > ceiling)
  1599 |                 goto malformed;
  1600 |             //  Expand cache if we need to; string is guaranteed to fit into
  1601 |             //  expansion space
  1602 |             if (cache_used + string_size > self->cache_size) {
  1603 |                 puts ("REALLOC");
  1604 |                 self->cache_size *= 2;
  1605 |                 self->cache = (char *) realloc (self->cache, self->cache_size);
  1606 |                 assert (self->cache);
  1607 |             }
  1608 |             *string_p = self->cache + cache_used;
  1609 |             memcpy (*string_p, needle, string_size);
  1610 |             cache_used += string_size;
  1611 |             self->cache [cache_used++] = 0;
  1612 |             needle += string_size;
  1613 |         }
  1614 |         else
  1615 |         if (*picptr == 'S') {
  1616 |             char **string_p = va_arg (argptr, char **);
  1617 |             size_t string_size;
  1618 |             GET_NUMBER4 (string_size);
  1619 |             if (string_size > MAX_ALLOC_SIZE
  1620 |             ||  needle + string_size > (ceiling))
  1621 |                 goto malformed;
> 1622 |             *string_p = (char *) malloc (string_size + 1);
  1623 |             assert (string_p);
  1624 |             memcpy (*string_p, needle, string_size);
  1625 |             (*string_p) [string_size] = 0;
  1626 |             needle += string_size;
  1627 |         }
  1628 |         else
  1629 |         if (*picptr == 'c') {
  1630 |             zchunk_t **chunk_p = va_arg (argptr, zchunk_t **);
  1631 |             size_t chunk_size;
  1632 |             GET_NUMBER4 (chunk_size);
  1633 |             if (chunk_size > MAX_ALLOC_SIZE
  1634 |             ||  needle + chunk_size > (ceiling))
  1635 |                 goto malformed;
  1636 |             *chunk_p = zchunk_new (needle, chunk_size);
  1637 |             needle += chunk_size;
  1638 |         }
  1639 |         else
  1640 |         if (*picptr == 'u') {
  1641 |             zuuid_t **uuid_p = va_arg (argptr, zuuid_t **);
  1642 |             *uuid_p = zuuid_new ();
  1643 |             if (zuuid_size (*uuid_p) > MAX_ALLOC_SIZE
  1644 |             ||  needle + zuuid_size (*uuid_p) > (ceiling))
  1645 |                 goto malformed;
  1646 |             zuuid_set (*uuid_p, needle);
  1647 |             needle += zuuid_size (*uuid_p);
  1648 |         }
  1649 |         else
  1650 |         if (*picptr == 'f') {
  1651 |             zframe_t **frame_p = va_arg (argptr, zframe_t **);
  1652 |             //  Get next frame off socket
  1653 |             if (!zsock_rcvmore (self))
  1654 |                 goto malformed;
  1655 |             *frame_p = zframe_recv (self);
  1656 |         }
  1657 |         else
  1658 |         if (*picptr == 'm') {
  1659 |             if (picptr [1]) {
  1660 |                 zsys_error ("zsock_brecv: 'm' (zmsg) only valid at end of picptr");
  1661 |                 assert (false);
  1662 |             }
  1663 |             zmsg_t **msg_p = va_arg (argptr, zmsg_t **);
  1664 |             //  Get zero or more remaining frames
  1665 |             if (!zsock_rcvmore (self))
  1666 |                 goto malformed;
  1667 |             *msg_p = zmsg_recv (self);
  1668 |         }
  1669 |         else {
  1670 |             zsys_error ("zsock_brecv: invalid picptr element '%c'", *picptr);
  1671 |             assert (false);
  1672 |         }
  1673 |         picptr++;
  1674 |     }
  1675 |     va_end (argptr);
  1676 |     zmq_msg_close (&msg);
  1677 |     return 0;
  1678 | 
  1679 |     //  Error return
  1680 |     malformed:
  1681 |         zmq_msg_close (&msg);
  1682 |         return -1;              //  Invalid message
  1683 | }
```

### Referenced Macro / Sibling Context
- Macro `GET_NUMBER1` (`src/zsock.c:1255`): `#define GET_NUMBER1(host) { \ \     if (needle + 1 > ceiling) \ \         goto malformed; \ \     (host) = *(byte *) needle; \ \     needle++; \ \ }`
- Macro `GET_NUMBER2` (`src/zsock.c:1263`): `#define GET_NUMBER2(host) { \ \     if (needle + 2 > ceiling) \ \         goto malformed; \ \     (host) = ((uint16_t) (needle [0]) << 8) \ \            +  (uint16_t) (needle [1]); \ \     needle += 2; \ \ }`
- Macro `GET_NUMBER4` (`src/zsock.c:1272`): `#define GET_NUMBER4(host) { \ \     if (needle + 4 > ceiling) \ \         goto malformed; \ \     (host) = ((uint32_t) (needle [0]) << 24) \ \            + ((uint32_t) (needle [1]) << 16) \ \            + ((uint32_t) (needle [2]) << 8) \ \            +  (uint32_t) (needle [3]); \ \     needle += 4; \`
- Macro `GET_NUMBER8` (`src/zsock.c:1283`): `#define GET_NUMBER8(host) { \ \     if (needle + 8 > ceiling) \ \         goto malformed; \ \     (host) = ((uint64_t) (needle [0]) << 56) \ \            + ((uint64_t) (needle [1]) << 48) \ \            + ((uint64_t) (needle [2]) << 40) \ \            + ((uint64_t) (needle [3]) << 32) \ \            + ((uint64_t) (needle [4]) << 24) \`

---
## HLD-060 — `src/zlistx.c:800-802` (`C`)
- **Enclosing Function**: `zlistx_test` | **Card SHA-256**: `06b350628184b942fec591fb479ca0be20712a1fbf9fec02eb42c96bf51aeb95`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-415-double-cleanup-same-object` | `CWE-415` (`pointer-lifetime`) | severity `ERROR`
- **Scanner Message**: CWE-415: Same cleanup/release helper is called twice on the same object without clearing ownership.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`

### Source Context (lines 783-918; `>` marks flagged lines 800-802)
```c
   783 | void
   784 | zlistx_test (bool verbose)
   785 | {
   786 |     printf (" * zlistx: ");
   787 | 
   788 |     //  @selftest
   789 |     zlistx_t *list = zlistx_new ();
   790 |     assert (list);
   791 |     assert (zlistx_size (list) == 0);
   792 | 
   793 |     //  Test operations on an empty list
   794 |     assert (zlistx_head (list) == NULL);
   795 |     assert (zlistx_first (list) == NULL);
   796 |     assert (zlistx_last (list) == NULL);
   797 |     assert (zlistx_next (list) == NULL);
   798 |     assert (zlistx_prev (list) == NULL);
   799 |     assert (zlistx_find (list, "hello") == NULL);
>  800 |     assert (zlistx_delete (list, NULL) == -1);
>  801 |     assert (zlistx_detach (list, NULL) == NULL);
>  802 |     assert (zlistx_delete (list, NULL) == -1);
   803 |     assert (zlistx_detach (list, NULL) == NULL);
   804 |     zlistx_purge (list);
   805 |     zlistx_sort (list);
   806 | 
   807 |     //  Use item handlers
   808 |     zlistx_set_destructor (list, (zlistx_destructor_fn *) zstr_free);
   809 |     zlistx_set_duplicator (list, (zlistx_duplicator_fn *) strdup);
   810 |     zlistx_set_comparator (list, (zlistx_comparator_fn *) strcmp);
   811 | 
   812 |     //  Try simple insert/sort/delete/next
   813 |     assert (zlistx_next (list) == NULL);
   814 |     zlistx_add_end (list, "world");
   815 |     assert (streq ((char *) zlistx_next (list), "world"));
   816 |     assert (streq ((char *) zlistx_head (list), "world"));
   817 |     zlistx_add_end (list, "hello");
   818 |     assert (streq ((char *) zlistx_prev (list), "hello"));
   819 |     zlistx_sort (list);
   820 |     assert (zlistx_size (list) == 2);
   821 |     void *handle = zlistx_find (list, "hello");
   822 |     char *item1 = (char *) zlistx_item (list);
   823 |     char *item2 = (char *) zlistx_handle_item (handle);
   824 |     assert (item1 == item2);
   825 |     assert (streq (item1, "hello"));
   826 |     zlistx_delete (list, handle);
   827 |     assert (zlistx_size (list) == 1);
   828 |     char *string = (char *) zlistx_detach (list, NULL);
   829 |     assert (streq (string, "world"));
   830 |     freen (string);
   831 |     assert (zlistx_size (list) == 0);
   832 | 
   833 |     //  Check next/back work
   834 |     //  Now populate the list with items
   835 |     zlistx_add_start (list, "five");
   836 |     zlistx_add_end   (list, "six");
   837 |     zlistx_add_start (list, "four");
   838 |     zlistx_add_end   (list, "seven");
   839 |     zlistx_add_start (list, "three");
   840 |     zlistx_add_end   (list, "eight");
   841 |     zlistx_add_start (list, "two");
   842 |     zlistx_add_end   (list, "nine");
   843 |     zlistx_add_start (list, "one");
   844 |     zlistx_add_end   (list, "ten");
   845 | 
   846 |     //  Test our navigation skills
   847 |     assert (zlistx_size (list) == 10);
   848 |     assert (streq ((char *) zlistx_last (list), "ten"));
   849 |     assert (streq ((char *) zlistx_prev (list), "nine"));
   850 |     assert (streq ((char *) zlistx_prev (list), "eight"));
   851 |     assert (streq ((char *) zlistx_prev (list), "seven"));
   852 |     assert (streq ((char *) zlistx_prev (list), "six"));
   853 |     assert (streq ((char *) zlistx_prev (list), "five"));
   854 |     assert (streq ((char *) zlistx_first (list), "one"));
   855 |     assert (streq ((char *) zlistx_next (list), "two"));
   856 |     assert (streq ((char *) zlistx_next (list), "three"));
   857 |     assert (streq ((char *) zlistx_next (list), "four"));
   858 | 
   859 |     //  Sort by alphabetical order
   860 |     zlistx_sort (list);
   861 |     assert (streq ((char *) zlistx_first (list), "eight"));
   862 |     assert (streq ((char *) zlistx_last (list), "two"));
   863 | 
   864 |     //  Moving items around
   865 |     handle = zlistx_find (list, "six");
   866 |     zlistx_move_start (list, handle);
   867 |     assert (streq ((char *) zlistx_first (list), "six"));
   868 |     zlistx_move_end (list, handle);
   869 |     assert (streq ((char *) zlistx_last (list), "six"));
   870 |     zlistx_sort (list);
   871 |     assert (streq ((char *) zlistx_last (list), "two"));
   872 | 
   873 |     //  Copying a list
   874 |     zlistx_t *copy = zlistx_dup (list);
   875 |     assert (copy);
   876 |     assert (zlistx_size (copy) == 10);
   877 |     assert (streq ((char *) zlistx_first (copy), "eight"));
   878 |     assert (streq ((char *) zlistx_last (copy), "two"));
   879 |     zlistx_destroy (&copy);
   880 | 
   881 |     //  Delete items while iterating
   882 |     string = (char *) zlistx_first (list);
   883 |     assert (streq (string, "eight"));
   884 |     string = (char *) zlistx_next (list);
   885 |     assert (streq (string, "five"));
   886 |     zlistx_delete (list, zlistx_cursor (list));
   887 |     string = (char *) zlistx_next (list);
   888 |     assert (streq (string, "four"));
   889 | 
   890 |     //  Test pack/unpack methods
   891 |     zframe_t *frame = zlistx_pack (list);
   892 |     copy = zlistx_unpack (frame);
   893 |     assert (copy);
   894 |     zframe_destroy (&frame);
   895 |     assert (zlistx_size (copy) == zlistx_size (list));
   896 | 
   897 |     char *item_orig = (char *) zlistx_first (list);
   898 |     char *item_copy = (char *) zlistx_first (copy);
   899 |     while (item_orig) {
   900 |         assert (strcmp(item_orig, item_copy) == 0);
   901 |         item_orig = (char *) zlistx_next (list);
   902 |         item_copy = (char *) zlistx_next (copy);
   903 |     }
   904 | 
   905 |     zlistx_destroy (&copy);
   906 | 
   907 |     zlistx_purge (list);
   908 |     zlistx_destroy (&list);
   909 | 
   910 |     test_numeric_sort();
   911 | 
   912 | #if defined (__WINDOWS__)
   913 |     zsys_shutdown();
   914 | #endif
   915 |     //  @end
   916 | 
   917 |     printf ("OK\n");
   918 | }
```

---
## HLD-061 — `src/zcert.c:115` (`C`)
- **Enclosing Function**: `zcert_new_from_txt` | **Card SHA-256**: `957369401010d32848e831485e3ba389c4a35600d61d4a9246e36f218d61b3c0`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`

### Source Context (lines 104-125; `>` marks flagged lines 115-115)
```c
   104 | zcert_t *
   105 | zcert_new_from_txt (const char *public_txt, const char *secret_txt)
   106 | {
   107 |     zcert_t *self = (zcert_t *) zmalloc (sizeof (zcert_t));
   108 |     assert (self);
   109 |     assert (public_txt);
   110 |     assert (secret_txt);
   111 | 
   112 |     self->metadata = zhash_new ();
   113 |     assert (self->metadata);
   114 |     zhash_autofree (self->metadata);
>  115 |     memcpy (self->public_txt, public_txt, 41);
   116 |     memcpy (self->secret_txt, secret_txt, 41);
   117 | #if (ZMQ_VERSION_MAJOR == 4)
   118 |     zmq_z85_decode (self->public_key, self->public_txt);
   119 |     zmq_z85_decode (self->secret_key, self->secret_txt);
   120 | #else
   121 |     strcpy (self->public_txt, FORTY_ZEROES);
   122 |     strcpy (self->secret_txt, FORTY_ZEROES);
   123 | #endif
   124 |     return self;
   125 | }
```

### Referenced Macro / Sibling Context
- Macro `FORTY_ZEROES` (`src/zcert.c:49`): `#define FORTY_ZEROES "0000000000000000000000000000000000000000"`

---
## HLD-062 — `src/zhttp_request.c:48` (`C`)
- **Enclosing Function**: `zhttp_request_new` | **Card SHA-256**: `b229e315424cf0939f52ee711eddfa64e4be51df04d721a9965f6a6f971ace71`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-120-strcpy-unsafe` | `CWE-120` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-120: Unsafe use of strcpy() --- no bounds checking. Use strncpy(), strlcpy(), or std::string instead.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`

### Source Context (lines 39-55; `>` marks flagged lines 48-48)
```c
    39 | zhttp_request_t *
    40 | zhttp_request_new (void)
    41 | {
    42 |     zhttp_request_t *self = (zhttp_request_t *) zmalloc (sizeof (zhttp_request_t));
    43 |     assert (self);
    44 | 
    45 |     self->headers = zhash_new ();
    46 |     zhash_autofree (self->headers);
    47 |     self->url = strdup ("/");
>   48 |     strcpy (self->method, "GET");
    49 |     self->content = NULL;
    50 |     self->free_content = false;
    51 |     self->username = NULL;
    52 |     self->password = NULL;
    53 | 
    54 |     return self;
    55 | }
```

### Referenced Macro / Sibling Context
- Declaration `strdup` (`bindings/qml/src/QmlZchunk.cpp:108`):
```c
QString QmlZchunk::strdup () {
    char *retStr_ = zchunk_strdup (self);
    QString retQStr_ = QString (retStr_);
    free (retStr_);
    return retQStr_;
};

///
```

---
## HLD-063 — `src/zdir.c:496` (`C`)
- **Enclosing Function**: `s_dir_flatten_paths` | **Card SHA-256**: `8f178bbd63ef4644c7dc6763a808dcc4dce133875f047c4a89b36c6c44d32654`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`

### Source Context (lines 489-514; `>` marks flagged lines 496-496)
```c
   489 | static int
   490 | s_dir_flatten_paths (zdir_t *self, char *parent, char **paths, int index)
   491 | {
   492 |     //  Flatten the files
   493 |     zlist_sort (self->files, s_file_compare);
   494 |     zfile_t *file = (zfile_t *) zlist_first (self->files);
   495 |     while (file) {
>  496 |         paths [index++] = (char *) zfile_filename(file, parent);
   497 |         file = (zfile_t *) zlist_next (self->files);
   498 |     }
   499 |     //  Flatten subdirectories, recursively
   500 |     zlist_sort (self->subdirs, s_dir_compare);
   501 |     zdir_t *subdir = (zdir_t *) zlist_first (self->subdirs);
   502 |     char endstr [2];
   503 |     endstr [0] = '/';
   504 |     endstr [1] = '\0';
   505 | 
   506 |     while (subdir) {
   507 |         // Remove the parent path and the first slash of the subdir path
   508 |         // Add a slash at the end of a subdirectory path
   509 |         paths [index++] = strcat (subdir->path + (strlen (parent) + 1), endstr);
   510 |         index = s_dir_flatten_paths (subdir, parent, paths, index);
   511 |         subdir = (zdir_t *) zlist_next (self->subdirs);
   512 |     }
   513 |     return index;
   514 | }
```

---
## HLD-064 — `src/zclock.c:203` (`C`)
- **Enclosing Function**: `zclock_log` | **Card SHA-256**: `798c5cef05a92e8a7d7eb3f6365d3c4527929dabdf0a48c4989e0efe7d99eece`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-134-printf-non-literal-format` | `CWE-134` (`format-provenance`) | severity `ERROR`
- **Scanner Message**: CWE-134: Non-literal format string in printf-family function --- use printf("%s", input) for arbitrary strings.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`

### Source Context (lines 192-207; `>` marks flagged lines 203-203)
```c
   192 | void
   193 | zclock_log (const char *format, ...)
   194 | {
   195 |     time_t curtime = time (NULL);
   196 |     struct tm *loctime = localtime (&curtime);
   197 |     char formatted [20];
   198 |     strftime (formatted, 20, "%y-%m-%d %H:%M:%S ", loctime);
   199 |     printf ("%s", formatted);
   200 | 
   201 |     va_list argptr;
   202 |     va_start (argptr, format);
>  203 |     vprintf (format, argptr);
   204 |     va_end (argptr);
   205 |     printf ("\n");
   206 |     fflush (stdout);
   207 | }
```

### Referenced Macro / Sibling Context
- Declaration `time` (`bindings/qml/src/QmlZclock.cpp:27`):
```c
int64_t QmlZclockAttached::time () {
    return zclock_time ();
};

///
//  Return current monotonic clock in milliseconds. Use this when you compute
//  time offsets. The monotonic clock is not affected by system changes and
//  so will never be reset backwards, unlike a system clock.
```
- Declaration `vprintf` (`bindings/qml/src/QmlZsys.cpp:205`):
```c
const QString QmlZsysAttached::vprintf (const QString &format, va_list argptr) {
    return QString (zsys_vprintf (format.toUtf8().data(), argptr));
};

///
//  Create UDP beacon socket; if the routable option is true, uses
//  multicast (not yet implemented), else uses broadcast. This method
//  and related ones might _eventually_ be moved to a zudp class.
```

---
## HLD-065 — `src/zframe.c:321` (`C`)
- **Enclosing Function**: `zframe_strhex` | **Card SHA-256**: `0fde1df9a5ce6b92a2c5e447a7f5239b37a62c64a1108068c8e6dff4e473db79`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-190-malloc-addition` | `CWE-190` (`allocation-arithmetic`) | severity `WARNING`
- **Scanner Message**: CWE-190: Addition in allocation size may overflow --- particularly with attacker-controlled length values.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`

### Source Context (lines 310-332; `>` marks flagged lines 321-321)
```c
   310 | char *
   311 | zframe_strhex (zframe_t *self)
   312 | {
   313 |     assert (self);
   314 |     assert (zframe_is (self));
   315 | 
   316 |     static const char
   317 |         hex_char [] = "0123456789ABCDEF";
   318 | 
   319 |     size_t size = zframe_size (self);
   320 |     byte *data = zframe_data (self);
>  321 |     char *hex_str = (char *) malloc (size * 2 + 1);
   322 |     if (!hex_str)
   323 |         return NULL;
   324 | 
   325 |     uint byte_nbr;
   326 |     for (byte_nbr = 0; byte_nbr < size; byte_nbr++) {
   327 |         hex_str [byte_nbr * 2 + 0] = hex_char [data [byte_nbr] >> 4];
   328 |         hex_str [byte_nbr * 2 + 1] = hex_char [data [byte_nbr] & 15];
   329 |     }
   330 |     hex_str [size * 2] = 0;
   331 |     return hex_str;
   332 | }
```

---
## HLD-066 — `src/zproc.c:454` (`C`)
- **Enclosing Function**: `s_fd_in_handler` | **Card SHA-256**: `ac203162b9caca4bef0481223ec733c40fe30c3a8f6cf287bbc2298b78181038`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`, `#include <crt_externs.h>`, `# include <direct.h>`, `# include <unistd.h>`, `#include <crt_externs.h>`

### Source Context (lines 443-468; `>` marks flagged lines 454-454)
```c
   443 | static int
   444 | s_fd_in_handler (zloop_t *self, zmq_pollitem_t *item, void *socket)
   445 | {
   446 | #if defined (PIPE_BUF)
   447 | #   define BUF_SIZE PIPE_BUF
   448 | #else
   449 | #   define BUF_SIZE 65535
   450 | #endif
   451 |     byte buf [BUF_SIZE];
   452 |     ssize_t r = 1;
   453 | 
>  454 |     memset (buf, '\0', BUF_SIZE);
   455 |     r = read (item->fd, buf, BUF_SIZE);
   456 |     if (r == -1) {
   457 |         zsys_warning ("read from fd %d: %s", item->fd, strerror (errno));
   458 |         return 0;
   459 |     }
   460 |     else
   461 |     if (r == 0)
   462 |         return 0;
   463 |     zframe_t *frame = zframe_new (buf, r);
   464 |     zsock_bsend (socket, "f", frame, NULL);
   465 |     zframe_destroy (&frame);
   466 |     return 0;
   467 | #undef BUF_SIZE
   468 | }
```

### Referenced Macro / Sibling Context
- Macro `BUF_SIZE` (`src/zproc.c:447`): `#   define BUF_SIZE PIPE_BUF`
- Declaration `read` (`bindings/qml/src/QmlZchunk.cpp:156`):
```c
QmlZchunk *QmlZchunkAttached::read (FILE *handle, size_t bytes) {
    QmlZchunk *retQ_ = new QmlZchunk ();
    retQ_->self = zchunk_read (handle, bytes);
    return retQ_;
};

///
//  Try to slurp an entire file into a chunk. Will read up to maxsize of
```

---
## HLD-067 — `src/zstr.c:427-431` (`C`)
- **Enclosing Function**: `zstr_recv_nowait` | **Card SHA-256**: `3039a9ee4ee9f291b0ed4d20245703e01d9d989e5371cbc16547820f4538614d`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-476-malloc-deref-index` | `CWE-476` (`null-dereference`) | severity `ERROR`
- **Scanner Message**: CWE-476: malloc() result dereferenced via array index [] without NULL check.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`, `#include <lz4.h>`

### Source Context (lines 415-434; `>` marks flagged lines 427-431)
```c
   415 | char *
   416 | zstr_recv_nowait (void *dest)
   417 | {
   418 |     assert (dest);
   419 |     void *handle = zsock_resolve (dest);
   420 | 
   421 |     zmq_msg_t message;
   422 |     zmq_msg_init (&message);
   423 |     if (zmq_recvmsg (handle, &message, ZMQ_DONTWAIT) < 0)
   424 |         return NULL;
   425 | 
   426 |     size_t size = zmq_msg_size (&message);
>  427 |     char *string = (char *) malloc (size + 1);
>  428 |     if (string) {
>  429 |         memcpy (string, zmq_msg_data (&message), size);
>  430 |         string [size] = 0;
>  431 |     }
   432 |     zmq_msg_close (&message);
   433 |     return string;
   434 | }
```

### Referenced Macro / Sibling Context
- Macro `ZMQ_DONTWAIT` (`include/czmq_prelude.h:738`): `#       define ZMQ_DONTWAIT     ZMQ_NOBLOCK`

---
## HLD-068 — `src/zdigest.c:175` (`C`)
- **Enclosing Function**: `zdigest_test` | **Card SHA-256**: `c35bbd3830a2221310103728fc985cd32b6dfd78c2e818b7c15e6d075d94b9e4`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`, `#include <secoid.h>`, `#include <sechash.h>`, `#include "foreign/sha1/sha1.inc_c"`

### Source Context (lines 168-196; `>` marks flagged lines 175-175)
```c
   168 | void
   169 | zdigest_test (bool verbose)
   170 | {
   171 |     printf (" * zdigest: ");
   172 | 
   173 |     //  @selftest
   174 |     byte *buffer = (byte *) zmalloc (1024);
>  175 |     memset (buffer, 0xAA, 1024);
   176 | 
   177 |     zdigest_t *digest = zdigest_new ();
   178 |     assert (digest);
   179 |     zdigest_update (digest, buffer, 1024);
   180 |     const byte *data = zdigest_data (digest);
   181 |     assert (data [0] == 0xDE);
   182 |     assert (data [1] == 0xB2);
   183 |     assert (data [2] == 0x38);
   184 |     assert (data [3] == 0x07);
   185 |     assert (streq (zdigest_string (digest),
   186 |                    "DEB23807D4FE025E900FE9A9C7D8410C3DDE9671"));
   187 |     zdigest_destroy (&digest);
   188 |     freen (buffer);
   189 | 
   190 | #if defined (__WINDOWS__)
   191 |     zsys_shutdown();
   192 | #endif
   193 |     //  @end
   194 | 
   195 |     printf ("OK\n");
   196 | }
```

### Referenced Macro / Sibling Context
- Declaration `streq` (`bindings/qml/src/QmlZchunk.cpp:117`):
```c
bool QmlZchunk::streq (const QString &string) {
    return zchunk_streq (self, string.toUtf8().data());
};

///
//  Transform zchunk into a zframe that can be sent in a message.
QmlZframe *QmlZchunk::pack () {
    QmlZframe *retQ_ = new QmlZframe ();
```

---
## HLD-069 — `src/ziflist.c:83` (`C`)
- **Enclosing Function**: `s_interface_new` | **Card SHA-256**: `2b9e73819c24397ad4da9b6bb72a934a6fa8389e736128c71ff2ccfe32813795`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-120-strcat-unsafe` | `CWE-120` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-120: Unsafe use of strcat() --- no bounds checking. Use strncat() or std::string append.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`

### Source Context (lines 61-119; `>` marks flagged lines 83-83)
```c
    61 | static interface_t *
    62 | s_interface_new (char *name, struct sockaddr *address, struct sockaddr *netmask,
    63 |         struct sockaddr *broadcast, const char *mac)
    64 | {
    65 |     char hbuf[NI_MAXHOST];
    66 |     int rc;
    67 | 
    68 |     interface_t *self = (interface_t *) zmalloc (sizeof (interface_t));
    69 |     assert (self);
    70 |     self->name = strdup (name);
    71 |     assert (self->name);
    72 | 
    73 |     rc = getnameinfo (address, address->sa_family == AF_INET ?
    74 |             sizeof (struct sockaddr_in) : sizeof (struct sockaddr_in6),
    75 |             hbuf, NI_MAXHOST, NULL, 0, NI_NUMERICHOST);
    76 |     assert (rc == 0);
    77 |     //  Some platform's getnameinfo, like Solaris, appear not to append the
    78 |     //  interface name when parsing a link-local IPv6 address. These addresses
    79 |     //  cannot be used without the interface, so we must append it manually.
    80 |     if (address->sa_family == AF_INET6 &&
    81 |             IN6_IS_ADDR_LINKLOCAL (&((struct sockaddr_in6 *)address)->sin6_addr) &&
    82 |             !strchr (hbuf, '%')) {
>   83 |         strcat (hbuf, "%");
    84 |         strcat (hbuf, name);
    85 |     }
    86 |     self->address = strdup (hbuf);
    87 |     assert (self->address);
    88 | 
    89 |     rc = getnameinfo (netmask, netmask->sa_family == AF_INET ?
    90 |             sizeof (struct sockaddr_in) : sizeof (struct sockaddr_in6),
    91 |             hbuf, NI_MAXHOST, NULL, 0, NI_NUMERICHOST);
    92 |     assert (rc == 0);
    93 |     self->netmask = strdup (hbuf);
    94 |     assert (self->netmask);
    95 | 
    96 |     if (address->sa_family == AF_INET) {
    97 |         //  If the returned broadcast address is the same as source
    98 |         //  address, build the broadcast address from the source
    99 |         //  address and netmask.
   100 |         if (((inaddr_t *)address)->sin_addr.s_addr == ((inaddr_t *)broadcast)->sin_addr.s_addr)
   101 |             ((inaddr_t *)broadcast)->sin_addr.s_addr |= ~(((inaddr_t *)netmask)->sin_addr.s_addr);
   102 | 
   103 |         rc = getnameinfo (broadcast, sizeof (struct sockaddr_in), hbuf, NI_MAXHOST,
   104 |                 NULL, 0, NI_NUMERICHOST);
   105 |         assert (rc == 0);
   106 |         self->broadcast = strdup (hbuf);
   107 |         assert (self->broadcast);
   108 |     } else {
   109 |         //  The default is link-local all-node multicast group fe02::1
   110 |         self->broadcast = strdup (zsys_ipv6_mcast_address ());
   111 |         assert (self->broadcast);
   112 |     }
   113 | 
   114 |     self->mac = strdup(mac);
   115 | 
   116 |     self->is_ipv6 = address->sa_family == AF_INET6 ? true : false;
   117 | 
   118 |     return self;
   119 | }
```

### Referenced Macro / Sibling Context
- Declaration `strdup` (`bindings/qml/src/QmlZchunk.cpp:108`):
```c
QString QmlZchunk::strdup () {
    char *retStr_ = zchunk_strdup (self);
    QString retQStr_ = QString (retStr_);
    free (retStr_);
    return retQStr_;
};

///
```

---
## HLD-070 — `src/zauth.c:332` (`C`)
- **Enclosing Function**: `s_add_property` | **Card SHA-256**: `8995c3f9ce988d0c7c47f3bff49f37ae57bf1e0e497c1c3c46e1076b27168986`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`

### Source Context (lines 327-341; `>` marks flagged lines 332-332)
```c
   327 | static size_t
   328 | s_add_property (unsigned char *ptr, const char *name, const void *value, size_t value_len)
   329 | {
   330 |     const size_t name_len = strlen (name);
   331 |     assert (name_len <= 255);
>  332 |     *ptr++ = (unsigned char) name_len;
   333 |     memcpy (ptr, name, name_len);
   334 |     ptr += name_len;
   335 |     assert (value_len <= 0x7FFFFFFF);
   336 |     s_put_uint32 (ptr, (uint32_t) value_len);
   337 |     ptr += 4;
   338 |     memcpy (ptr, value, value_len);
   339 | 
   340 |     return 1 + name_len + 4 + value_len;
   341 | }
```

---
## HLD-071 — `src/zhash.c:752-754` (`C`)
- **Enclosing Function**: `zhash_unpack` | **Card SHA-256**: `e322c94be5a0d470d9b01c3af142bc76b35d803931bc59ef26bc5e52e856065b`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-476-malloc-deref-index` | `CWE-476` (`null-dereference`) | severity `ERROR`
- **Scanner Message**: CWE-476: malloc() result dereferenced via array index [] without NULL check.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`

### Source Context (lines 723-770; `>` marks flagged lines 752-754)
```c
   723 | zhash_t *
   724 | zhash_unpack (zframe_t *frame)
   725 | {
   726 |     zhash_t *self = zhash_new ();
   727 |     if (!self)
   728 |         return NULL;
   729 |     assert (frame);
   730 |     if (zframe_size (frame) < 4)
   731 |         return self;            //  Arguable...
   732 | 
   733 |     byte *needle = zframe_data (frame);
   734 |     byte *ceiling = needle + zframe_size (frame);
   735 |     size_t nbr_items = ntohl (*(uint32_t *) needle);
   736 |     needle += 4;
   737 |     while (nbr_items && needle < ceiling) {
   738 |         //  Get key as string
   739 |         size_t key_size = *needle++;
   740 |         if (needle + key_size <= ceiling) {
   741 |             char key [256];
   742 |             memcpy (key, needle, key_size);
   743 |             key [key_size] = 0;
   744 |             needle += key_size;
   745 | 
   746 |             //  Get value as longstr
   747 |             if (needle + 4 <= ceiling) {
   748 |                 size_t value_size = ntohl (*(uint32_t *) needle);
   749 |                 needle += 4;
   750 |                 //  Be wary of malformed frames
   751 |                 if (needle + value_size <= ceiling) {
>  752 |                     char *value = (char *) malloc (value_size + 1);
>  753 |                     memcpy (value, needle, value_size);
>  754 |                     value [value_size] = 0;
   755 |                     needle += value_size;
   756 | 
   757 |                     //  Hash takes ownership of value
   758 |                     if (zhash_insert (self, key, value)) {
   759 |                         zhash_destroy (&self);
   760 |                         break;
   761 |                     }
   762 |                 }
   763 |             }
   764 |         }
   765 |     }
   766 |     //  Hash will free values in destructor
   767 |     if (self)
   768 |         zhash_autofree (self);
   769 |     return self;
   770 | }
```

---
## HLD-072 — `src/zarmour.c:178` (`C`)
- **Enclosing Function**: `s_base64_decode` | **Card SHA-256**: `6ba530e59bf2fd164f30c6d18a7e3775962197f97ca09af72f7cfa487cdc8f35`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`

### Source Context (lines 157-188; `>` marks flagged lines 178-178)
```c
   157 | static byte *
   158 | s_base64_decode (const char *data, size_t *size, const char *alphabet, size_t linebreakchars)
   159 | {
   160 |     size_t length = strlen (data);
   161 |     while (length > 0 && !strchr (alphabet, data [length - 1]))
   162 |         --length;
   163 |     const byte *needle = (const byte *) data;
   164 |     const byte *ceiling = (const byte *) (data + length);
   165 | 
   166 |     length -= linebreakchars;
   167 |     *size = 3 * (length / 4) + ((length % 4)? length % 4 - 1 : 0) + 1;
   168 |     byte *bytes = (byte *) zmalloc (*size);
   169 |     if (!bytes)
   170 |         return NULL;
   171 | 
   172 |     byte *dec = bytes;
   173 |     byte i1, i2, i3, i4;
   174 |     while (needle < ceiling) {
   175 |         _NEXT_CHAR (i1, needle, ceiling, alphabet, _NO_CONVERT);
   176 |         _NEXT_CHAR (i2, needle, ceiling, alphabet, _NO_CONVERT);
   177 |         if (i1 != 0xff && i2 != 0xff)
>  178 |             *dec++ = i1 << 2 | i2 >> 4;
   179 |         _NEXT_CHAR (i3, needle, ceiling, alphabet, _NO_CONVERT);
   180 |         if (i2 != 0xff && i3 != 0xff)
   181 |             *dec++ = i2 << 4 | i3 >> 2;
   182 |         _NEXT_CHAR (i4, needle, ceiling, alphabet, _NO_CONVERT);
   183 |         if (i3 != 0xff && i4 != 0xff)
   184 |             *dec++ = i3 << 6 | i4;
   185 |     }
   186 |     *dec = 0;
   187 |     return bytes;
   188 | }
```

---
## HLD-073 — `src/zhash.c:752` (`C`)
- **Enclosing Function**: `zhash_unpack` | **Card SHA-256**: `31fcf9a8fc3e4d979cf6954f56090d890d0eabef9a15ed8dffd1dd6a5012f68a`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-190-malloc-addition` | `CWE-190` (`allocation-arithmetic`) | severity `WARNING`
- **Scanner Message**: CWE-190: Addition in allocation size may overflow --- particularly with attacker-controlled length values.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`

### Source Context (lines 723-770; `>` marks flagged lines 752-752)
```c
   723 | zhash_t *
   724 | zhash_unpack (zframe_t *frame)
   725 | {
   726 |     zhash_t *self = zhash_new ();
   727 |     if (!self)
   728 |         return NULL;
   729 |     assert (frame);
   730 |     if (zframe_size (frame) < 4)
   731 |         return self;            //  Arguable...
   732 | 
   733 |     byte *needle = zframe_data (frame);
   734 |     byte *ceiling = needle + zframe_size (frame);
   735 |     size_t nbr_items = ntohl (*(uint32_t *) needle);
   736 |     needle += 4;
   737 |     while (nbr_items && needle < ceiling) {
   738 |         //  Get key as string
   739 |         size_t key_size = *needle++;
   740 |         if (needle + key_size <= ceiling) {
   741 |             char key [256];
   742 |             memcpy (key, needle, key_size);
   743 |             key [key_size] = 0;
   744 |             needle += key_size;
   745 | 
   746 |             //  Get value as longstr
   747 |             if (needle + 4 <= ceiling) {
   748 |                 size_t value_size = ntohl (*(uint32_t *) needle);
   749 |                 needle += 4;
   750 |                 //  Be wary of malformed frames
   751 |                 if (needle + value_size <= ceiling) {
>  752 |                     char *value = (char *) malloc (value_size + 1);
   753 |                     memcpy (value, needle, value_size);
   754 |                     value [value_size] = 0;
   755 |                     needle += value_size;
   756 | 
   757 |                     //  Hash takes ownership of value
   758 |                     if (zhash_insert (self, key, value)) {
   759 |                         zhash_destroy (&self);
   760 |                         break;
   761 |                     }
   762 |                 }
   763 |             }
   764 |         }
   765 |     }
   766 |     //  Hash will free values in destructor
   767 |     if (self)
   768 |         zhash_autofree (self);
   769 |     return self;
   770 | }
```

---
## HLD-074 — `src/zosc.c:210` (`C`)
- **Enclosing Function**: `zosc_fromframe` | **Card SHA-256**: `effe3e8d54169477ea4fe5b7ec4de8425b97be49e3ab18009d655b7317c32539`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include <winsock2.h>           //  needed for ntohll/htonll`, `#include "czmq_classes.h"`, `#include <sys/endian.h>`, `#include <machine/endian.h>`, `#include <endian.h>`

### Source Context (lines 200-214; `>` marks flagged lines 210-210)
```c
   200 | zosc_t *
   201 | zosc_fromframe (zframe_t *frame)
   202 | {
   203 |     assert (frame);
   204 |     assert (zframe_is(frame));
   205 |     size_t data_len = zframe_size(frame);
   206 |     assert (data_len);
   207 |     //  unfortunately we need to copy the data
   208 |     //  otherwise we cannot destroy the zframe
   209 |     byte *data = (byte *)zmalloc( data_len );
>  210 |     memcpy(data, zframe_data(frame), data_len);
   211 |     assert(data);
   212 |     zframe_destroy(&frame);
   213 |     return zosc_frommem((char *)data, data_len);
   214 | }
```

---
## HLD-075 — `src/ztrie.c:129-137` (`C`)
- **Enclosing Function**: `s_ztrie_node_new` | **Card SHA-256**: `ea22b73760f3a2d41f52d24027fafdd3040bc5088316be81f3cf3d864e6f83a5`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-476-malloc-deref-index` | `CWE-476` (`null-dereference`) | severity `ERROR`
- **Scanner Message**: CWE-476: malloc() result dereferenced via array index [] without NULL check.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`

### Source Context (lines 113-155; `>` marks flagged lines 129-137)
```c
   113 | static ztrie_node_t *
   114 | s_ztrie_node_new (ztrie_node_t *parent, char *token, int token_len, zlistx_t *param_keys, int token_type)
   115 | {
   116 |     ztrie_node_t *self = (ztrie_node_t *) zmalloc (sizeof (ztrie_node_t));
   117 |     assert (self);
   118 | 
   119 |     //  Initialize properties
   120 |     self->token = s_strndup (token, token_len);
   121 |     self->token_type = token_type;
   122 |     self->token_len = token_len;
   123 |     self->endpoint = false;
   124 |     self->parameter_count = 0;
   125 |     self->parameter_names = NULL;
   126 |     self->parameter_values = NULL;
   127 |     if (param_keys && zlistx_size (param_keys) > 0) {
   128 |         self->parameter_count = zlistx_size (param_keys);
>  129 |         self->parameter_names = (char **) malloc (sizeof (char *) * self->parameter_count);
>  130 |         self->parameter_values = (char **) malloc (sizeof (char *) * self->parameter_count);
>  131 |         char *key = (char *) zlistx_first (param_keys);
>  132 |         size_t index;
>  133 |         for (index = 0; index < zlistx_size (param_keys); index++) {
>  134 |             self->parameter_names [index] = key;
>  135 |             self->parameter_values [index] = NULL;
>  136 |             key = (char *) zlistx_next (param_keys);
>  137 |         }
   138 |     }
   139 |     if (self->token_type == NODE_TYPE_REGEX || self->token_type == NODE_TYPE_PARAM)
   140 |         self->regex = zrex_new (self->token);
   141 |     self->data = NULL;
   142 |     //  Initialize relationships
   143 |     self->parent = parent;
   144 |     if (self->parent) {
   145 |         zlistx_add_end (self->parent->children, self);
   146 |         //  Sort regexes to the end to avoid conlficts
   147 |         zlistx_sort (self->parent->children);
   148 |     }
   149 |     size_t parent_path_len = self->parent? self->parent->path_len: 0;
   150 |     self->path_len = parent_path_len + strlen (self->token) + 1; // +1 path delimiter
   151 |     self->children = zlistx_new ();
   152 |     zlistx_set_comparator (self->children, s_ztrie_node_compare);
   153 | 
   154 |     return self;
   155 | }
```

### Referenced Macro / Sibling Context
- Macro `NODE_TYPE_REGEX` (`src/ztrie.c:34`): `#define NODE_TYPE_REGEX     1  //  Node with regex token`
- Macro `NODE_TYPE_PARAM` (`src/ztrie.c:35`): `#define NODE_TYPE_PARAM     2  //  Node with named regex token and capturing group(s)`

---
## HLD-076 — `src/zstr.c:233` (`C`)
- **Enclosing Function**: `zstr_recv_compress` | **Card SHA-256**: `b0f7a6aeed756d886660c5d90521ce8a04d61a6db7d2f770a9fc46058e3d7903`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-190-malloc-addition` | `CWE-190` (`allocation-arithmetic`) | severity `WARNING`
- **Scanner Message**: CWE-190: Addition in allocation size may overflow --- particularly with attacker-controlled length values.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`, `#include <lz4.h>`

### Source Context (lines 201-246; `>` marks flagged lines 233-233)
```c
   201 | char *
   202 | zstr_recv_compress (void *source)
   203 | {
   204 |     assert (source);
   205 | #ifndef HAVE_LIBLZ4
   206 |     return NULL;
   207 | #else
   208 | 
   209 |     void *handle = zsock_resolve (source);
   210 | 
   211 |     zmsg_t *msg = zmsg_recv (handle);
   212 |     if (!msg)
   213 |         return NULL;
   214 | 
   215 | #if defined (ZMQ_SERVER)
   216 |     //  Grab routing ID if we're reading from a SERVER socket (ZMQ 4.2 and later)
   217 |     if (zsock_is (source) && zsock_type (source) == ZMQ_SERVER)
   218 |         zsock_set_routing_id ((zsock_t *) source, zmsg_routing_id (msg));
   219 | #endif
   220 |     //  Filter a signal that may come from a dying actor
   221 |     if (zmsg_signal (msg) >= 0) {
   222 |         zmsg_destroy (&msg);
   223 |         return NULL;
   224 |     }
   225 | 
   226 |     //  Size and data
   227 |     if (zmsg_size (msg) != 2) {
   228 |         zmsg_destroy (&msg);
   229 |         return NULL;
   230 |     }
   231 | 
   232 |     size_t size = *((size_t *)zframe_data (zmsg_first (msg)));
>  233 |     char *string = (char *) malloc (size + 1);
   234 |     if (string) {
   235 |         zframe_t *data_frame = zmsg_next (msg);
   236 |         int rc = LZ4_decompress_safe ((char *)zframe_data (data_frame),
   237 |             string, zframe_size (data_frame), size);
   238 |         string [size] = 0;
   239 |         if (rc < 0) {
   240 |             zstr_free (&string);
   241 |         }
   242 |     }
   243 |     zmsg_destroy (&msg);
   244 |     return string;
   245 | #endif
   246 | }
```

### Referenced Macro / Sibling Context
- Declaration `socket` (`bindings/qml/src/QmlZsys.cpp:42`):
```c
void *QmlZsysAttached::socket (int type, const QString &filename, size_t lineNbr) {
    return zsys_socket (type, filename.toUtf8().data(), lineNbr);
};

///
//  Destroy/close a ZMQ socket. You should call this for every socket you
//  create using zsys_socket().
//  *** This is for CZMQ internal use only and may change arbitrarily ***
```

---
## HLD-077 — `src/zstr.c:141-145` (`C`)
- **Enclosing Function**: `zstr_recv` | **Card SHA-256**: `6d9df215f3752878e21c2b83c632bcf3d4421129a603f64d4ea647e51656f05a`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-476-malloc-deref-index` | `CWE-476` (`null-dereference`) | severity `ERROR`
- **Scanner Message**: CWE-476: malloc() result dereferenced via array index [] without NULL check.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`, `#include <lz4.h>`

### Source Context (lines 124-148; `>` marks flagged lines 141-145)
```c
   124 | char *
   125 | zstr_recv (void *source)
   126 | {
   127 |     assert (source);
   128 |     void *handle = zsock_resolve (source);
   129 | 
   130 |     zmq_msg_t message;
   131 |     zmq_msg_init (&message);
   132 |     if (zmq_recvmsg (handle, &message, 0) < 0)
   133 |         return NULL;
   134 | 
   135 | #if defined (ZMQ_SERVER)
   136 |     //  Grab routing ID if we're reading from a SERVER socket (ZMQ 4.2 and later)
   137 |     if (zsock_is (source) && zsock_type (source) == ZMQ_SERVER)
   138 |         zsock_set_routing_id ((zsock_t *) source, zmq_msg_routing_id (&message));
   139 | #endif
   140 |     size_t size = zmq_msg_size (&message);
>  141 |     char *string = (char *) malloc (size + 1);
>  142 |     if (string) {
>  143 |         memcpy (string, zmq_msg_data (&message), size);
>  144 |         string [size] = 0;
>  145 |     }
   146 |     zmq_msg_close (&message);
   147 |     return string;
   148 | }
```

### Referenced Macro / Sibling Context
- Declaration `socket` (`bindings/qml/src/QmlZsys.cpp:42`):
```c
void *QmlZsysAttached::socket (int type, const QString &filename, size_t lineNbr) {
    return zsys_socket (type, filename.toUtf8().data(), lineNbr);
};

///
//  Destroy/close a ZMQ socket. You should call this for every socket you
//  create using zsys_socket().
//  *** This is for CZMQ internal use only and may change arbitrarily ***
```

---
## HLD-078 — `src/zhttp_client.c:94` (`C`)
- **Enclosing Function**: `write_data` | **Card SHA-256**: `d4126eab49d4d1082233214a06f958625dcdb35854f837602b28a1e54ca42dc6`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-190-malloc-addition` | `CWE-190` (`allocation-arithmetic`) | severity `WARNING`
- **Scanner Message**: CWE-190: Addition in allocation size may overflow --- particularly with attacker-controlled length values.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`, `#include <curl/curl.h>`

### Source Context (lines 87-106; `>` marks flagged lines 94-94)
```c
    87 | size_t write_data (void *buffer, size_t size, size_t nmemb, void *userp) {
    88 |     http_request_t *request = (http_request_t *) userp;
    89 | 
    90 |     size_t offset = 0;
    91 | 
    92 |     if (request->response_content == NULL) {
    93 |         request->response_content_length = nmemb;
>   94 |         request->response_content = (char*)malloc (request->response_content_length + 1);
    95 |     }
    96 |     else {
    97 |         offset = request->response_content_length;
    98 |         request->response_content_length += nmemb;
    99 |         request->response_content = (char*) realloc (request->response_content, request->response_content_length + 1);
   100 |     }
   101 | 
   102 |     memcpy (request->response_content + offset, buffer, nmemb);
   103 |     request->response_content[request->response_content_length] = '\0';
   104 | 
   105 |     return nmemb;
   106 | }
```

---
## HLD-079 — `src/zchunk.c:449-453` (`C`)
- **Enclosing Function**: `zchunk_strdup` | **Card SHA-256**: `91c29ae09ded734ca0082a2900783e158926c3157cbb6eeb9eb991acafd48f49`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-476-malloc-deref-index` | `CWE-476` (`null-dereference`) | severity `ERROR`
- **Scanner Message**: CWE-476: malloc() result dereferenced via array index [] without NULL check.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`

### Source Context (lines 442-455; `>` marks flagged lines 449-453)
```c
   442 | char *
   443 | zchunk_strdup (zchunk_t *self)
   444 | {
   445 |     assert (self);
   446 |     assert (zchunk_is (self));
   447 | 
   448 |     size_t size = zchunk_size (self);
>  449 |     char *string = (char *) malloc (size + 1);
>  450 |     if (string) {
>  451 |         memcpy (string, zchunk_data (self), size);
>  452 |         string [size] = 0;
>  453 |     }
   454 |     return string;
   455 | }
```

---
## HLD-080 — `src/zhash.c:572-582` (`C`)
- **Enclosing Function**: `zhash_load` | **Card SHA-256**: `1c6bc65a52eb6436d60c3cc674cce2c19507f2d0e707c2825e936207e3b5e441`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-416-use-after-release-helper-member` | `CWE-416` (`pointer-lifetime`) | severity `WARNING`
- **Scanner Message**: CWE-416: Pointer passed to a release/free helper and then dereferenced through a member access.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).)`
- **Top File Includes**: `#include "czmq_classes.h"`

### Source Context (lines 568-610; `>` marks flagged lines 572-582)
```c
   568 | int
   569 | zhash_load (zhash_t *self, const char *filename)
   570 | {
   571 |     assert (self);
>  572 |     zhash_autofree (self);
>  573 | 
>  574 |     //  Whether or not file exists, we'll track the filename and last
>  575 |     //  modification date (0 for unknown files), so that zhash_refresh ()
>  576 |     //  will always work after zhash_load (), to load a newly-created
>  577 |     //  file.
>  578 | 
>  579 |     //  Take copy of filename in case self->filename is same string.
>  580 |     char *filename_copy = strdup (filename);
>  581 |     assert (filename_copy);
>  582 |     freen (self->filename);
   583 |     self->filename = filename_copy;
   584 |     self->modified = zsys_file_modified (self->filename);
   585 | 
   586 |     FILE *handle = fopen (self->filename, "r");
   587 |     if (handle) {
   588 |         char *buffer = (char *) zmalloc (1024);
   589 |         assert (buffer);
   590 |         while (fgets (buffer, 1024, handle)) {
   591 |             //  Skip lines starting with "#" or that do not look like
   592 |             //  name=value data.
   593 |             char *equals = strchr (buffer, '=');
   594 |             if (buffer [0] == '#' || equals == buffer || !equals)
   595 |                 continue;
   596 | 
   597 |             //  Buffer may end in newline, which we don't want
   598 |             if (buffer [strlen (buffer) - 1] == '\n')
   599 |                 buffer [strlen (buffer) - 1] = 0;
   600 |             *equals++ = 0;
   601 |             zhash_update (self, buffer, equals);
   602 |         }
   603 |         freen (buffer);
   604 |         fclose (handle);
   605 |     }
   606 |     else
   607 |         return -1; // Failed to open file for reading
   608 | 
   609 |     return 0;
   610 | }
```

### Referenced Macro / Sibling Context
- Declaration `strdup` (`bindings/qml/src/QmlZchunk.cpp:108`):
```c
QString QmlZchunk::strdup () {
    char *retStr_ = zchunk_strdup (self);
    QString retQStr_ = QString (retStr_);
    free (retStr_);
    return retQStr_;
};

///
```
