-- A book and receipt chain written by SDK 5.6.2. Never regenerate it with a later SDK.
BEGIN TRANSACTION;
CREATE TABLE omni_blocks (
            height INTEGER PRIMARY KEY, block_hash TEXT UNIQUE, header TEXT NOT NULL,
            receipt_id TEXT UNIQUE, receipt TEXT);
INSERT INTO "omni_blocks" VALUES(0,'79498f2b2777a3ea606076968d3edce3a07beb32b0a79967ffc0021bb399561c','{"block_hash":"79498f2b2777a3ea606076968d3edce3a07beb32b0a79967ffc0021bb399561c","height":0,"history_root":"79498f2b2777a3ea606076968d3edce3a07beb32b0a79967ffc0021bb399561c","kind":"GENESIS","omniroot":"79498f2b2777a3ea606076968d3edce3a07beb32b0a79967ffc0021bb399561c","previous_hash":"0000000000000000000000000000000000000000000000000000000000000000","receipt_id":null,"signature":null,"timestamp":100}',NULL,NULL);
INSERT INTO "omni_blocks" VALUES(1,'9329d469297b3075b09a824310665c0a5c8b7eaabe85a02bbd27cc0cdcf57477','{"block_hash":"9329d469297b3075b09a824310665c0a5c8b7eaabe85a02bbd27cc0cdcf57477","height":1,"history_root":"e4f4e547fd56b5ae206b354001eca9e366048780f212390e2fee5b4417ddd1b5","kind":"JOB","omniroot":"a661727edab19bbd94fc3b21579cd731a7a66b62f098d920ba6f8c904004cc7b","previous_hash":"79498f2b2777a3ea606076968d3edce3a07beb32b0a79967ffc0021bb399561c","receipt_id":"bf5d282acf05ded83933c8bd08af0f1c8cf35b9ca727a654988c2e4770751bdf","signature":"AA","timestamp":9100}','bf5d282acf05ded83933c8bd08af0f1c8cf35b9ca727a654988c2e4770751bdf','{"block":{"block_hash":"9329d469297b3075b09a824310665c0a5c8b7eaabe85a02bbd27cc0cdcf57477","height":1,"history_root":"e4f4e547fd56b5ae206b354001eca9e366048780f212390e2fee5b4417ddd1b5","kind":"JOB","omniroot":"a661727edab19bbd94fc3b21579cd731a7a66b62f098d920ba6f8c904004cc7b","previous_hash":"79498f2b2777a3ea606076968d3edce3a07beb32b0a79967ffc0021bb399561c","receipt_id":"bf5d282acf05ded83933c8bd08af0f1c8cf35b9ca727a654988c2e4770751bdf","signature":"AA","timestamp":9100},"block_hash":"9329d469297b3075b09a824310665c0a5c8b7eaabe85a02bbd27cc0cdcf57477","height":1,"kind":"JOB","payload":{"n":1},"payload_digest":"097e4842b3d3e6c311e30511845d20c98e63f451fa79b5584cc71f38f24ee82e","previous_hash":"79498f2b2777a3ea606076968d3edce3a07beb32b0a79967ffc0021bb399561c","proof":{"count":2,"path":["edd2f00d1ece173f5bc6426829a2bf8c009c14194f34ff492fbab1c30c5c4cd6"],"position":0},"public":true,"receipt_id":"bf5d282acf05ded83933c8bd08af0f1c8cf35b9ca727a654988c2e4770751bdf","signature":"AA","timestamp":9100}');
CREATE TABLE vouch_accounts (
            account TEXT PRIMARY KEY, shares INTEGER NOT NULL CHECK(shares>=0));
INSERT INTO "vouch_accounts" VALUES('SPEC_COMMONS_BOUNTY_POOL',7998000000000);
INSERT INTO "vouch_accounts" VALUES('FOUNDER_CUSTODIAN_TREASURY',1000000000000);
INSERT INTO "vouch_accounts" VALUES('UPSTREAM_SPEC_RIGHTS_POOL',0);
INSERT INTO "vouch_accounts" VALUES('VERIFIER_AUDIT_POOL',140001);
INSERT INTO "vouch_accounts" VALUES('worker_builtin_0',125000000000);
INSERT INTO "vouch_accounts" VALUES('worker_builtin_1',125000000000);
INSERT INTO "vouch_accounts" VALUES('worker_builtin_2',125000000000);
INSERT INTO "vouch_accounts" VALUES('worker_builtin_3',125000000000);
INSERT INTO "vouch_accounts" VALUES('worker_builtin_4',125000000000);
INSERT INTO "vouch_accounts" VALUES('worker_builtin_5',125000000000);
INSERT INTO "vouch_accounts" VALUES('worker_builtin_6',125000000000);
INSERT INTO "vouch_accounts" VALUES('worker_builtin_7',125000000000);
INSERT INTO "vouch_accounts" VALUES('buyer',1949958842);
INSERT INTO "vouch_accounts" VALUES('hold:paid',0);
INSERT INTO "vouch_accounts" VALUES('host',6860024);
INSERT INTO "vouch_accounts" VALUES('hold:stay',40038067);
INSERT INTO "vouch_accounts" VALUES('hold:taken',3002855);
INSERT INTO "vouch_accounts" VALUES('hold:clear:b1',103);
INSERT INTO "vouch_accounts" VALUES('hold:clear:b2',103);
INSERT INTO "vouch_accounts" VALUES('author',5);
CREATE TABLE vouch_clear (
            batch TEXT PRIMARY KEY, source_slice TEXT NOT NULL, claim TEXT NOT NULL,
            phase TEXT NOT NULL, disputed INTEGER NOT NULL DEFAULT 0);
INSERT INTO "vouch_clear" VALUES('b1','invoice-1','{"asset":"KNC-GENESIS:share","creditor":"author","debtor":"buyer","matures_at":1,"shares":103,"source_slice":"invoice-1","terms":"terms"}','DISPUTED',1);
INSERT INTO "vouch_clear" VALUES('b2','invoice-2','{"asset":"KNC-GENESIS:share","creditor":"author","debtor":"buyer","matures_at":1,"shares":103,"source_slice":"invoice-2","terms":"terms"}','PREPARED',0);
CREATE TABLE vouch_clock (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), stamp INTEGER, idx TEXT);
INSERT INTO "vouch_clock" VALUES(1,9001,'18446587877197128954');
CREATE TABLE vouch_holds (
            hold_id TEXT PRIMARY KEY, payer TEXT, seller TEXT, principal INTEGER,
            expected_end INTEGER, shares INTEGER, status TEXT);
INSERT INTO "vouch_holds" VALUES('paid','buyer','host',7000000,NULL,7000025,'SETTLED');
INSERT INTO "vouch_holds" VALUES('stay','buyer','host',40000000,1000000,40038067,'OPEN');
INSERT INTO "vouch_holds" VALUES('taken','buyer','host',3000000,1000000,3002855,'OPEN');
CREATE TABLE vouch_ops (
            seq INTEGER PRIMARY KEY, op_id TEXT UNIQUE, request_hash TEXT, stamp INTEGER,
            idx TEXT, result TEXT NOT NULL);
INSERT INTO "vouch_ops" VALUES(1,'prefund','e0fa3999eb2ada93852ed3f1470401eb1b7dc2339f334b8ebc78bf9f1326734b',100,'18446744073709551616','{"amount_micro_knc":2000000000,"deltas":{"SPEC_COMMONS_BOUNTY_POOL":-2000000000,"buyer":2000000000},"index_q64":"18446744073709551616","op_id":"prefund","stamp":100}');
INSERT INTO "vouch_ops" VALUES(2,'lock:paid','c6f2d3c09d07bf04567b6d3db1a58f4817a216add7b2925d93bec085b084f51e',4000,'18446675635573670386','{"buyer_buffer":0,"deltas":{"buyer":-7000025,"hold:paid":7000025},"expected_end":null,"hold_id":"paid","index_q64":"18446675635573670386","op_id":"lock:paid","principal":7000000,"shares":7000025,"stamp":4000}');
INSERT INTO "vouch_ops" VALUES(3,'close:paid','66ddae684e74ab482183481b52b161c2f6f66551cdeddd8257c722b4a092dad3',4500,'18446666861472048482','{"deltas":{"VERIFIER_AUDIT_POOL":140001,"buyer":0,"hold:paid":-7000025,"host":6860024},"hold_id":"paid","index_q64":"18446666861472048482","op_id":"close:paid","paid_micro_knc":6999995,"paid_shares":7000025,"refund_shares":0,"seller_shortfall_micro_knc":5,"stamp":4500,"status":"SETTLED"}');
INSERT INTO "vouch_ops" VALUES(4,'lock:stay','d6877623d78f2ef50d3e7ca055965e5a191ef260fa76531544db285214ed3646',5000,'18446658087374599951','{"buyer_buffer":37881,"deltas":{"buyer":-40038067,"hold:stay":40038067},"expected_end":1000000,"hold_id":"stay","index_q64":"18446658087374599951","op_id":"lock:stay","principal":40000000,"shares":40038067,"stamp":5000}');
INSERT INTO "vouch_ops" VALUES(5,'lock:taken','24a917bf8a1c776c150043df5a59716d018acb74dfb996920c59be20c05644df',5100,'18446656332555611048','{"buyer_buffer":2841,"deltas":{"buyer":-3002855,"hold:taken":3002855},"expected_end":1000000,"hold_id":"taken","index_q64":"18446656332555611048","op_id":"lock:taken","principal":3000000,"shares":3002855,"stamp":5100}');
INSERT INTO "vouch_ops" VALUES(6,'close:taken','53f9f117e477a86195aaf24ea217880a006b531306c9f762edc3151da7461e7d',5200,'18446654577736789080','{"amount_micro_knc":1,"deltas":{"buyer":0},"index_q64":"18446654577736789080","op_id":"close:taken","stamp":5200}');
INSERT INTO "vouch_ops" VALUES(7,'clear:PREPARE:b1','b790af81bcfda260b871f87865551f86322e5489e658d185bc9ef6af91a1fba0',6000,'18446640539192222998','{"batch":"b1","claim":{"asset":"KNC-GENESIS:share","creditor":"author","debtor":"buyer","matures_at":1,"shares":103,"source_slice":"invoice-1","terms":"terms"},"deltas":{"buyer":-103,"hold:clear:b1":103},"index_q64":"18446640539192222998","op_id":"clear:PREPARE:b1","phase":"PREPARED","stamp":6000}');
INSERT INTO "vouch_ops" VALUES(8,'clear:PREPARE:b2','0cb0f26f0c00b0f3f2494e2a84c5087188667edf561785238aec0961ecf465bb',6100,'18446638784374903443','{"batch":"b2","claim":{"asset":"KNC-GENESIS:share","creditor":"author","debtor":"buyer","matures_at":1,"shares":103,"source_slice":"invoice-2","terms":"terms"},"deltas":{"buyer":-103,"hold:clear:b2":103},"index_q64":"18446638784374903443","op_id":"clear:PREPARE:b2","phase":"PREPARED","stamp":6100}');
INSERT INTO "vouch_ops" VALUES(9,'clear:COMMIT:b2','53f9f117e477a86195aaf24ea217880a006b531306c9f762edc3151da7461e7d',6200,'18446637029557750823','{"amount_micro_knc":1,"deltas":{"buyer":0},"index_q64":"18446637029557750823","op_id":"clear:COMMIT:b2","stamp":6200}');
INSERT INTO "vouch_ops" VALUES(10,'later','5a1242f29ebceba6d5f5564d555b1355188f6e7a2285202b6efcf75249a20b46',9001,'18446587877197128954','{"amount_micro_knc":5,"deltas":{"author":5,"buyer":-5},"index_q64":"18446587877197128954","op_id":"later","stamp":9001}');
CREATE TABLE vouch_postings (
            op_id TEXT NOT NULL REFERENCES vouch_ops(op_id),
            account TEXT NOT NULL, delta_shares INTEGER NOT NULL, PRIMARY KEY(op_id,account));
INSERT INTO "vouch_postings" VALUES('prefund','buyer',2000000000);
INSERT INTO "vouch_postings" VALUES('prefund','SPEC_COMMONS_BOUNTY_POOL',-2000000000);
INSERT INTO "vouch_postings" VALUES('lock:paid','hold:paid',7000025);
INSERT INTO "vouch_postings" VALUES('lock:paid','buyer',-7000025);
INSERT INTO "vouch_postings" VALUES('close:paid','host',6860024);
INSERT INTO "vouch_postings" VALUES('close:paid','VERIFIER_AUDIT_POOL',140001);
INSERT INTO "vouch_postings" VALUES('close:paid','buyer',0);
INSERT INTO "vouch_postings" VALUES('close:paid','hold:paid',-7000025);
INSERT INTO "vouch_postings" VALUES('lock:stay','hold:stay',40038067);
INSERT INTO "vouch_postings" VALUES('lock:stay','buyer',-40038067);
INSERT INTO "vouch_postings" VALUES('lock:taken','hold:taken',3002855);
INSERT INTO "vouch_postings" VALUES('lock:taken','buyer',-3002855);
INSERT INTO "vouch_postings" VALUES('close:taken','buyer',0);
INSERT INTO "vouch_postings" VALUES('clear:PREPARE:b1','hold:clear:b1',103);
INSERT INTO "vouch_postings" VALUES('clear:PREPARE:b1','buyer',-103);
INSERT INTO "vouch_postings" VALUES('clear:PREPARE:b2','hold:clear:b2',103);
INSERT INTO "vouch_postings" VALUES('clear:PREPARE:b2','buyer',-103);
INSERT INTO "vouch_postings" VALUES('clear:COMMIT:b2','buyer',0);
INSERT INTO "vouch_postings" VALUES('later','author',5);
INSERT INTO "vouch_postings" VALUES('later','buyer',-5);
CREATE UNIQUE INDEX vouch_clear_exclusive
            ON vouch_clear(source_slice) WHERE phase != 'ABORTED';
COMMIT;
