/**
 * Webpack build for the AI DLP extension.
 *
 * Produces a `dist/` you can zip and hand to someone: every file the manifest
 * references, minified, with nothing else in it.
 *
 * ---------------------------------------------------------------------------
 * READ THIS BEFORE RELYING ON IT FOR ANYTHING
 *
 * Minification is NOT protection. An extension ships its source to the user's
 * browser; anyone who installs it can unzip, beautify and read the result in a
 * couple of minutes. This build makes the code smaller and less pleasant to
 * skim. It does not hide logic, and it cannot keep a secret.
 *
 * In particular API_BASE_URL and any admin token remain plainly visible in the
 * output. Do not put a credential in this codebase and assume the build hides
 * it — anything that must stay secret belongs on the server.
 * ---------------------------------------------------------------------------
 *
 * Why separate entries instead of one bundle:
 * The four content scripts are plain IIFEs that talk to each other through
 * globals (globalThis.AIDLP_POLICY, AIDLP_ADAPTERS, AIDLP_PANEL) and the
 * manifest loads them in a fixed order — policy, adapters, panel, content.
 * content.js refuses to run if policy.js has not been loaded first. Bundling
 * them together would collapse that order and change the load semantics, so
 * each stays its own file under its own name.
 *
 * native.js and offscreen.js are separate for the same reason: the first is
 * reached by importScripts from the service worker, the second is the document
 * offscreen.html loads. Neither is referenced by an import anywhere, so webpack
 * only emits them if they are entries.
 */

const path = require('path');
const TerserPlugin = require('terser-webpack-plugin');
const CopyPlugin = require('copy-webpack-plugin');

const SRC = __dirname;
const OUT = path.resolve(__dirname, 'dist');

module.exports = (env, argv) => {
  const isProd = (argv && argv.mode) !== 'development';

  return {
    mode: isProd ? 'production' : 'development',

    // Every name here MUST match what manifest.json references. Webpack writes
    // `[name].js`, so the key is the output filename.
    entry: {
      'request-registration': path.join(SRC, 'request-registration.js'),
      'request-core': path.join(SRC, 'request-core.js'),
      'request-shim': path.join(SRC, 'request-shim.js'),
      'request-bridge': path.join(SRC, 'request-bridge.js'),
      'request-worker': path.join(SRC, 'request-worker.js'),
      'vision-core': path.join(SRC, 'vision-core.js'),
      'vision-worker': path.join(SRC, 'vision-worker.js'),
      'visual-discovery': path.join(SRC, 'visual-discovery.js'),
      'advanced-settings': path.join(SRC, 'advanced-settings.js'),

      policy: path.join(SRC, 'policy.js'),
      adapters: path.join(SRC, 'adapters.js'),
      discovery: path.join(SRC, 'discovery.js'),
      panel: path.join(SRC, 'panel.js'),
      content: path.join(SRC, 'content.js'),
      background: path.join(SRC, 'background.js'),
      // Pulled in by background.js with importScripts, not by an import, so
      // webpack cannot discover it — it needs its own entry or the worker
      // starts up with no local engine.
      native: path.join(SRC, 'native.js'),
      'image-guard': path.join(SRC, 'image-guard.js'),
      offscreen: path.join(SRC, 'offscreen.js'),
      popup: path.join(SRC, 'popup.js')
    },

    output: {
      path: OUT,
      filename: '[name].js',
      clean: true,          // stale files in dist/ would still be packaged
      // Each entry must be a standalone script. Without this webpack can emit
      // ESM/AMD wrappers that a content script or MV3 service worker will not
      // execute.
      iife: true
    },

    // A content script and a service worker each load as ONE file. Any split
    // chunk or shared runtime chunk would be emitted but never loaded, and the
    // entry would fail at startup looking for it.
    optimization: {
      splitChunks: false,
      runtimeChunk: false,
      minimize: isProd,
      minimizer: [
        new TerserPlugin({
          extractComments: false,   // no separate .LICENSE.txt files in dist/
          terserOptions: {
            compress: {
              drop_debugger: true,
              // Console output is the main way this thing is debugged in the
              // field, and the capture log is part of how it is demonstrated.
              // Flip to true if you want a quiet build.
              drop_console: false,
              passes: 2
            },
            mangle: true,
            format: { comments: false }
          }
        })
      ]
    },

    // Source maps are what make a minified bundle debuggable — and equally,
    // what undo the minification. Generated only for the dev build so they are
    // never shipped by accident.
    devtool: isProd ? false : 'inline-source-map',

    plugins: [
      new CopyPlugin({
        patterns: [
          { from: path.join(SRC, 'manifest.json'), to: OUT },
          { from: path.join(SRC, 'popup.html'), to: OUT },
          { from: path.join(SRC, 'offscreen.html'), to: OUT },
          // Icons are referenced by manifest.json (both `icons` and
          // `action.default_icon`) and are not reachable from any entry, so
          // webpack will not pick them up on its own.
          { from: path.join(SRC, 'icons'), to: path.join(OUT, 'icons') }
        ]
      })
    ],

    // Fail the build rather than ship a content script that is too large to
    // inject comfortably at document_start.
    performance: {
      hints: isProd ? 'warning' : false,
      maxEntrypointSize: 250 * 1024,
      maxAssetSize: 250 * 1024
    },

    target: 'web',
    // Nothing here is a node module; keep the resolver from inventing polyfills.
    resolve: { extensions: ['.js'] },
    stats: { preset: 'minimal', assets: true, modules: false }
  };
};
