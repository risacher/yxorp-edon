"use strict";

const fs = require('fs');
const path = require('path');
//const http = require('follow-redirects').http;
const { Certificate, PrivateKey } = require('@fidm/x509')
const http = require('http');
const net = require('net');
const tls = require('tls');
const https = require('https');
const http2 = require('http2');
const proxy = require('http2-proxy');
const repl = require('repl');
const util = require('util')
const constants = require('constants')
//const httpProxy = require('http-proxy');
const proxyTable = require('./proxy-table.js')
const ocsp = require('ocsp')
const escape = require('escape-html')
const jwt = require('jsonwebtoken')
const os = require('os')
const { X509Certificate } = require('crypto');
//var tls = require('tls');
//tls.CLIENT_RENEG_LIMIT = 2; //default is 3, which should be okay
//tls.CLIENT_RENEG_WINDOW = 1 / 0;
var ocspCache = new ocsp.Cache();

//copied from http2-proxy
const CONNECTION = 'connection'
const HOST = 'host'
const KEEP_ALIVE = 'keep-alive'
const PROXY_AUTHORIZATION = 'proxy-authorization'
const PROXY_CONNECTION = 'proxy-connection'
const TE = 'te'
const FORWARDED = 'forwarded'
const TRAILER = 'trailer'
const TRANSFER_ENCODING = 'transfer-encoding'
const UPGRADE = 'upgrade'
const VIA = 'via'
const AUTHORITY = ':authority'
const HTTP2_SETTINGS = 'http2-settings'

var debug = {
    "proxy": false,
    "upgrade": true,
    "onRes": false,
    "proxy-headers": false,
    "ocsp": false,
    "routing": false,
    "config": true,
    "reneg": true,
    'jwt': true,
    'tls': true,
    'modules': true,
    'error': true
};


/* In node's http, a bunch of Symbols() are used as keys, but since
 * they are not exported from the module, there is no clean way to use
 * them outsode the module.  This is intentional, but for I wanted to
 * access those anyway.  So I found this evil hack to find a reference
 * to the opaque keys. */

/* as ugly a hack as ever I saw.  Fortunately, not needed */
const outHeadersKey = Object.getOwnPropertySymbols(new http.OutgoingMessage())
      .filter((e,i,a) => {return (e.toString() === "Symbol(outHeadersKey)"); })[0];

var table;

function log (category, args) {
  if (debug[category]) {
    console.log.apply(null, [category, ...Array.prototype.slice.call(arguments, 1)]);
  }
}

var config, config_file = "conf/proxyconf.json";

function processOptions(options) {
  // Skip the first two elements (node path and script path)
  options = options.slice(2);

  for (let i = 0; i < options.length; i++) {
    const arg = options[i];
    // Check for "-f" flag
    if (arg === "-f") {
      // Get the filename from the next argument
      if (i + 1 < options.length) {
        config_file = options[i + 1];
      } else {
        console.error("Missing filename after -f flag");
        process.exit(1);
      }
      return; // Exit after finding the config file
    }
  }
}


processOptions(process.argv);

config_file = fs.readFileSync(config_file, "utf8");

try{ 
  config = JSON.parse(config_file);
} catch (err) {
  log('error', "error parsing config");
  log('error', "error was "+ err.message);
}

//var jwtKey = fs.readFileSync(config.jwtKey, "utf8");

                                  
function getClientCert(req, res, cb) {
  var socket = req.connection;
  var result = socket.renegotiate(optClientAuth, function(err){
    if (!err) {
      // catch errors - getPeerCertificate() can be undef if user something goes wrong
      var token = jwt.sign({CN: req.connection.getPeerCertificate().subject.CN,
                            exp: Math.floor(new Date().getTime()/1000) + 7*24*60*60,
                            iat: Math.floor(Date.now() / 1000) - 30 },
                           jwtKey);
      log('jwt', token);
      
      res.setHeader('Set-Cookie', ['jwt='+token+'; Path=/; Secure']);   
      cb(req, res);
      
    } else {
      console.log(err.message);
    }
  });
}



var read_routes = function(event, filename) {
  var routes_file = fs.readFileSync(config.routes);
  var routes_json;
  try {
    routes_json = JSON.parse(routes_file);
  } catch (err) {
    log('error', "error parsing json file");
    log('error', "routes_file: ", routes_file);
    log('error', "routes_json: ", routes_json);
    log('error', "error was "+ err.message);
  }
  if (typeof(routes_json) == 'object') {
    table = new proxyTable.ProxyTable({router: routes_json});
    log('config', "routes: ", routes_json);
  } else {
    log('error', "routes_json not an object: ", typeof(routes_json));
  }
  fs.realpath(config.routes, (err, resolvedPath) => fs.watch(resolvedPath, {persistent: false}, read_routes));
};

read_routes();


function parseCertChain(chain) {
  chain = chain.split('\n');
  var ca = [];
  var cert = [];
  var line;
  while (chain.length > 0) {
    line = chain.shift();
    cert.push(line); 
    if (line.match(/-END CERTIFICATE-/)) {
      ca.push(cert.join('\n'));
      cert = [];
    }
  }
  return ca;
}

const finalhandler = require('finalhandler');

const defaultWebHandler = (err, req, res) => {
  if (err) {
    console.error('web proxy error', err)
    finalhandler(req, res)(err)
  }
}

const defaultWSHandler = (err, req, socket, head) => {
  if (err) {
    console.error('ws proxy error', err)
    socket.destroy()
  }
}

const route = function (req) {
    // Never pass on a client-supplied X-Forwarded-For.  The proxy.web() path
    // overwrites it in onReq, but proxy.ws() copies req.headers verbatim, so
    // without this a WebSocket upgrade could forge the client address that
    // backends (e.g. ttyx -> fail2ban) rely on.
    if (req.socket && req.socket.remoteAddress) {
      req.headers['x-forwarded-for'] = req.socket.remoteAddress;
    } else {
      delete req.headers['x-forwarded-for'];
    }
    if (req.headers[':authority']) { req.headers.host = req.headers[':authority'];}
    log('proxy',  'Incoming REQ:', req.socket.encrypted, req.headers.host, req.url, req.socket.remoteAddress, req.socket.localPort);
    log('proxy-headers', 'Incoming REQ Headers', JSON.stringify(req.headers));
    
    var target = table.getProxyLocation(req);
    if (target) {
	target.method = req.method;
	log('routing',  'target: ', JSON.stringify(target) );
    }
    
    if (null == target) {
	log ('routing', "UNMATCHED request, attempt default target: ", req.url);
	req.headers.host = config.defaultTarget;
	target = table.getProxyLocation(req);
	if (target) { log('routing',  'target: ', JSON.stringify(target) ); }
	else { log('routing',  'UNMATCHED request with default target: ', JSON.stringify(target) ); }
    }
    if (target) { target.method = req.method; }
    return target;
}


const listener = function (req, res) {

        

    var target = route(req);
    if (null == target) {
      res.writeHead(502);
      res.end("502 Bad Gateway\n\n" + "MATCHLESS request: "+ escape(req.headers.host+req.url));
      return;
    }

//  console.log("this ", this.iface_opts);
//  console.log("req ", req);
//  console.log("res ", res);
  
  if (this.iface_opts.forceTLS && ! req.socket.encrypted) {
    let now = new Date();
    if (now < https_options.validTo && now > https_options.validFrom) {
      res.writeHead(302, {
        'Location': `https://${req.headers.host}${req.url}`
        //add other headers here...
      });
      res.end();
      return;
    }
  }

    
/* commented out because http2 cant do reactive client certs as of 2019-09-05    
    if (target.options && target.options.requestCert
	&& (req.connection.socket instanceof http2.Http2Stream)) {
	var socket = req.connection;
	console.log('socet', socket);
	var result = socket.renegotiate(optClientAuth, function(err){
	    if (!err) {
		console.log("inside hardcoded renegotiate callback");
		// catch errors - getPeerCertificate() can be undef if something goes wrong
//		var token = jwt.sign({CN: req.connection.getPeerCertificate().subject.CN,
//				      exp: Math.floor(new Date().getTime()/1000) + 7*24*60*60,
//				      iat: Math.floor(Date.now() / 1000) - 30 },
//				     jwtKey);
//		console.log('jwt:', token);
		
//		res.setHeader('Set-Cookie', ['jwt='+token+'; Path=/; Secure']);   
//		res.writeHead(200);
//		res.end("<pre>"
//			+JSON.stringify(req.connection.getCipher(),null, "  ")
		// 	+"\n"
		// 	+JSON.stringify(req.connection.getPeerCertificate(),null, "  ")
		// 	+"</pre>"
		// 	+"Authenticated Hello World\n");
		// //        cb(req, res);
		
	    } else {
		console.log(err.message);
	    }
	});
    }
*/	
  proxy.web(req, res, {
    onReq: (req, options) => {
      if (! options.headers) { options.headers={}; }
      //log('proxy-headers', 'arguments', options);
      if (req.socket) {
        req.socket.remoteAddress ? (options.headers['x-forwarded-for'] = req.socket.remoteAddress) : null;
        req.socket.localPort ? (options.headers['x-forwarded-port'] = req.socket.localPort) : null;
        options.headers['x-forwarded-proto'] = req.socket.encrypted ? 'https' : 'http';
      }
      if ( req.headers['host'] ) {
        options.headers['x-forwarded-host'] = req.headers['host'];
        options.headers['host'] = req.headers['host'];
      }
      options.rejectUnauthorized = false;
      options.trackRedirects = true;
      options.host = target.host;
      options.hostname = target.hostname;
      options.port = target.port;
      options.path = target.path;
      options.protocol = target.protocol+':';
      var r = (target.protocol === 'http')?
          http.request(options)
          : https.request(options);
      // Confirmed via a live 504: outbound requests can be handed a REUSED
      // keep-alive socket from the agent's pool (reusedSocket: true in the
      // HttpError), which can still be carrying a stale idle-timeout from
      // the pool's own housekeeping — one that was never meant to apply to
      // *this* request's actual duration. Long-polling (Socket.io) requests
      // are legitimately held open by the backend for a while; disable the
      // timeout on this request explicitly rather than trust whatever the
      // reused socket happened to have set on it. http2-proxy's own
      // setupSocket() already does the equivalent for the WS-upgrade path
      // (see onProxyReqUpgrade) — this is the same fix for the plain
      // (non-upgrade) proxied-request path, which that helper never covers.
      r.setTimeout(0);
      // this is evil black magic, but works for node's http clientRequest
      //r[outHeadersKey].host = ['host', req.headers.host] ;
      log('proxy-headers', 'proxyReq', r[outHeadersKey]);
      return r;
    },
    //		  onRes: onResHandler
  }, defaultWebHandler );
};

// basically lifted from http2-proxy/index.js, but copied here so I
// can add a log statement or otherwise mod it.
function onResHandler (req, res, proxyRes) {
  log('onRes', proxyRes.url, proxyRes.statusCode);
  const headers = setupHeaders(proxyRes.headers);
  res.statusCode = proxyRes.statusCode
  for (const [ key, value ] of Object.entries(headers)) {
    res.setHeader(key, value)
  }
  proxyRes.pipe(res)
}

// direct from http2-proxy/index.js
function sanitize (name) {
  return name ? name.trim().toLowerCase() : ''
}

function setupHeaders (headers) {
  const connection = sanitize(headers[CONNECTION])

  if (connection && connection !== CONNECTION && connection !== KEEP_ALIVE) {
    for (const name of connection.split(',')) {
      delete headers[name.trim()]
    }
  }

  // Remove hop by hop headers
  delete headers[CONNECTION]
  delete headers[KEEP_ALIVE]
  delete headers[TRANSFER_ENCODING]
  delete headers[TE]
  delete headers[UPGRADE]
  delete headers[PROXY_AUTHORIZATION]
  delete headers[PROXY_CONNECTION]
  delete headers[TRAILER]
  delete headers[HTTP2_SETTINGS]

  return headers
}

const upgrade = function (req, socket, head) {
    req.which = 'inbound';
    log('upgrade', "REQ HEADERS", req.headers, req.url);
    var target = route(req);
    if (null != target) {
	target.protocol = target.protocol.replace(/http$/, 'http:');
	log('upgrade', "TARGET OPTIONS", target);
	proxy.ws(req, socket, head, {
	    onReq: (req, options) => {
                options.host = target.host;                  
                options.hostname = target.hostname;
                options.port = target.port;
                options.path = target.path;
                var r = (target.protocol.match(/^(http|ws):?$/))?
		    http.request(options)
		    : https.request(options);
                // Same reasoning as the plain proxy.web() onReq handler
                // above: a reused pooled socket could carry a stale timeout
                // that fires before the WS handshake/upgrade completes,
                // i.e. before http2-proxy's own setupSocket() gets a chance
                // to disable it on response. Belt-and-suspenders.
                r.setTimeout(0);
                return r;
	    }
	}, defaultWSHandler);
    } else {
	socket.close()
    }
};


var https_options;
var optClientAuth = {
  requestCert: true,
  rejectUnauthorized: true
};

var http_servers = [];;
var https_servers = [];;
var certwatchers = [];
var cert_reload_timer;
const CERT_RELOAD_DELAY = 2000; // ms of quiet before re-reading the cert files


function init_http2(addr, port, opts) {
  https_options = {
    allowHTTP1: true,
    key: fs.readFileSync(config.serverKey, 'utf8'),
    cert: fs.readFileSync(config.serverCert, 'utf8'),
      secureOptions: constants.SSL_OP_NO_SSLv3 | constants.SSL_OP_NO_SSLv2 | constants.SSL_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION,
//      requestCert: true,
//      rejectUnauthorized: false, 
    //secureOptions:require('constants').SSL_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION,
    // https://certsimple.com/blog/a-plus-node-js-ssl
//    SNICallback: processSNI,
    ciphers: [
      "ECDHE-ECDSA-AES128-GCM-SHA256",
      "ECDHE-ECDSA-CHACHA20-POLY1305",
      "ECDHE-RSA-AES128-GCM-SHA256",
      "ECDHE-RSA-CHACHA20-POLY1305",
      "ECDHE-ECDSA-AES256-GCM-SHA384",
      "ECDHE-RSA-AES256-GCM-SHA384",
      //"ECDHE-RSA-AES256-SHA256",
      //"ECDHE-RSA-AES256-SHA384",
      //"DHE-RSA-AES256-SHA384",
      //"DHE-RSA-AES256-SHA256",
      //"ECDHE-RSA-AES128-SHA256",
      //"DHE-RSA-AES128-SHA256",
      //"HIGH",
      "!aNULL",
      "!eNULL",
      "!EXPORT",
      "!DES",
      "!RC4",
      "!MD5",
      "!PSK",
      "!SRP",
      "!CAMELLIA"
    ].join(':')
  };
  if (config.CACerts) {
    https_options['ca'] = parseCertChain(fs.readFileSync(config.CACerts, 'utf8'))
  }
  if (opts.requestCert) {
    https_options.requestCert = opts.requestCert;
    https_options.rejectUnauthorized = opts.requestCert;
  }
  let x509 = new X509Certificate(https_options.cert);
  https_options.validTo = new Date (x509.validTo);
  https_options.validFrom = new Date (x509.validFrom);
  log('tls', `cert.subject ${x509.subject}`);
  log('tls', `cert.validTo ${https_options.validTo}`);
  log('tls', `cert.validFrom ${https_options.validFrom}`);

  
//  if (https_server) { https_server.close(); }
  log('tls', `*** reloading https_server ${addr}:${port} ***`) ;
  
  let https_server = http2.createSecureServer(https_options).listen({'port': port,
                                                                     'host': addr});
  https_server.on('error', skip_if_in_use(addr, port));
  https_servers.push(https_server);
  https_server.tls_options = https_options; // reused by reload_certs()
  https_server.iface_opts = opts;
  // Node's default keepAliveTimeout (5s) applies to the client-facing socket
  // for the HTTP/1.1 fallback path (allowHTTP1) — including the socket used
  // for a WebSocket upgrade, which nothing here ever exempts from it (see
  // setupSocket() in http2-proxy: it disables the timeout on the proxy's
  // own outbound connection to the backend, never on this client-facing
  // side). Once armed, that dormant timeout fires ~5s later on an already-
  // upgraded raw WS tunnel and writes an HTTP-style response onto it,
  // which the client sees as "Invalid frame header" — and the same
  // unbounded default kills long-held long-polling requests too (a 504).
  // Raised to an hour rather than disabled entirely (0): keeps a backstop
  // against truly-abandoned connections on an internet-facing proxy, while
  // being far larger than any real request/connection here ever needs.
  // headersTimeout must stay >= keepAliveTimeout (Node requirement).
  https_server.keepAliveTimeout = 60 * 60 * 1000;
  https_server.headersTimeout   = 60 * 60 * 1000;
  https_server.on('request', listener);
  https_server.on('upgrade', upgrade);
  https_server.on('secureConnection', (s)=>{
      log('tls', 'got SERVER secureConnect');
      //let s = req.connection;
      let cert = s.getPeerCertificate(false);
      if (cert && cert.subject && cert.subject.CN) {
          log('tls', `client subject ${cert.subject.CN}`);
      } else {
          log('tls', `no client cert`);
      }
      if (s.alpnProtocol) {
          log(tls, `got alpnProtocol ${s.alpnProtocol}`);
      }
  });
  ocsp.getOCSPURI(https_options.cert, function(err, uri) { 
    if( err ) {
      log('ocsp', "No OCSP URI, disabling OCSP: ", err);
    } else {
      https_server.on('OCSPRequest', function(cert, issuer, cb) {
        log('ocsp', "OCSP request");
//        log('ocsp', "OCSP cert", cert);  // This should be the my server cert
//        log('ocsp', "OCSP issuer", issuer); // This should be my issuer's cert
        ocsp.getOCSPURI(cert, function(err, uri) {
//          log('ocsp', "OCSP cert", cert);
//          log('ocsp', "OCSP issuer", issuer);
          
          if (err) {
            return cb(err);
          }        
          
          var req = ocsp.request.generate(cert, issuer);
          var options = {
            url: uri,
            ocsp: req.data
          };
          
          ocspCache.probe(req.id, function(e, res) {
            if (res) {
              log('ocsp', "OCSP hit", req.id);                
              return cb(null, res.response);
            }
            ocspCache.request(req.id, options, function(a,b) {
              log('ocsp', "OCSP miss", req.id);
              cb(a,b);
            });
          });
          
        });
      });
    }
  });
}

// Swap a renewed cert into the running servers.  Existing connections are
// untouched; new handshakes get the new cert.  On any error (unreadable file,
// key that doesn't match the cert, ...) keep serving the old one.
function reload_certs() {
  try {
    const key = fs.readFileSync(config.serverKey, 'utf8');
    const cert = fs.readFileSync(config.serverCert, 'utf8');
    if (https_servers.every((s) => s.tls_options.key === key && s.tls_options.cert === cert)) {
      return;
    }
    const x509 = new X509Certificate(cert);
    const validTo = new Date(x509.validTo);
    const validFrom = new Date(x509.validFrom);
    const updates = https_servers.map((server) => {
      const options = { ...server.tls_options, key, cert, validTo, validFrom };
      tls.createSecureContext(options); // throws if unusable, before any server is changed
      return [server, options];
    });
    for (const [server, options] of updates) {
      server.setSecureContext(options);
      server.tls_options = options;
      https_options = options; // listener checks validTo/validFrom here
    }
    log('tls', `reloaded cert on ${updates.length} server(s): ${x509.subject}, valid to ${validTo}`);
  } catch (err) {
    log('error', `cert reload failed, keeping the current cert: ${err.message}`);
  }
}

// Watch the directories, not the files: certbot renews by repointing symlinks,
// and a watch on the file itself follows the link to the old, unchanging target.
// The delay lets certbot finish updating both the key and the cert.
function watch_certs() {
  certwatchers.forEach((w) => w.close());
  const dirs = new Set([config.serverCert, config.serverKey].map((f) => path.dirname(f)));
  certwatchers = [...dirs].map((dir) => {
    log('tls', `watching for cert changes in ${dir}`);
    const watcher = fs.watch(dir, {persistent: false}, () => {
      clearTimeout(cert_reload_timer);
      cert_reload_timer = setTimeout(reload_certs, CERT_RELOAD_DELAY);
    });
    watcher.on('error', (err) => log('error', `cert watcher on ${dir}: ${err.message}`));
    return watcher;
  });
}

// If an address is already in use, keep serving on the others.  Only give up
// if none is left, so that whatever started the proxy can try again.
var listener_count = 0;
function skip_if_in_use(addr, port) {
  listener_count++;
  return (err) => {
    if (err.code !== 'EADDRINUSE') { throw err; }
    log('error', `${addr}:${port} is already in use, skipping`);
    if (--listener_count === 0) {
      log('error', 'no address left to listen on');
      process.exit(1);
    }
  };
}

function start_services() {
  listener_count = 0;
  http_servers.forEach((e,i,a)=>{e.close()});
  http_servers = []
  https_servers.forEach((e,i,a)=>{e.close()});
  https_servers = []
  const ifaces = os.networkInterfaces();

  for (const [iface, opts] of Object.entries(config.interfaces)) {
    if (!ifaces[iface]) { console.warn(`Warning: interface ${iface} not found, skipping`); continue; }
    let addresses = ifaces[iface].map((e)=>e.address);
    for (let addr of addresses) {
      if (addr.match(/^fe80/)) { continue; }
      for (const [port, service] of Object.entries(opts.ports)) {
        if (service == 'http') {
	  console.log(`starting http server on ${addr}:${port}`);
	  let server = http.createServer({ }).listen({"host": addr,
                                                      "port": parseInt(port,10)});
          server.on('error', skip_if_in_use(addr, port));
          server.iface_opts = opts;
          // See the matching comment on https_server above — same fix,
          // same reasoning, for the plain-HTTP listener.
          server.keepAliveTimeout = 60 * 60 * 1000;
          server.headersTimeout   = 60 * 60 * 1000;
	  server.on('request', listener);
	  server.on('upgrade', upgrade);
        }
        if (service == 'http2') {
	  console.log(`starting http2 server on ${addr}:${port}`);
	  init_http2(addr, parseInt(port,10), opts);
        }
      }
    }
  }
}

start_services();
if (https_servers.length) { watch_certs(); }
//init_https();

// start REPL 

var help = `REPL processes javascript, but the only two objects are debug and table
(and help)

you can say something like:
   debug.tls = false;
`;

const r = repl.start('> ');
Object.defineProperty(r.context, 'debug', {
  configurable: true,
  enumerable: true,
  value: debug
});
Object.defineProperty(r.context, 'help', {
  configurable: true,
  enumerable: true,
  value: help
});
Object.defineProperty(r.context, 'table', {
  configurable: true,
  enumerable: true,
  value: table
});
// end REPL
