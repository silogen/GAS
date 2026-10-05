// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Sending hook events to the hook index, shared by the hook and the drain.
//
// The HEC token it uses must be scoped to the hook index, so Splunk refuses
// the canonical index to it whatever this code sends.

import { SplunkHecSink } from "../shared/splunk_hec_sink.js";
import { readTokenFile } from "../shared/secret_file.js";

/**
 * Send events in chunks and return the ids Splunk accepted. A chunk that is not
 * fully accepted stops the send, so everything after it stays unsent for the
 * next drain rather than being reported as sent.
 *
 * @param {object[]} events
 * @param {{ hecUrl: string, hecTokenFile: string, index: string, ack: boolean }} splunk
 * @param {{ chunkSize?: number, sinkOptions?: object, readFile?: Function }} [opts]
 * @returns {Promise<{ sent: string[], error: string|null }>}
 */
export async function shipToHookIndex(events, splunk, { chunkSize = 50, sinkOptions = {}, readFile } = {}) {
  let token;
  try {
    token = readTokenFile(splunk.hecTokenFile, { readFile });
  } catch (e) {
    return { sent: [], error: e.message };
  }
  const sent = [];
  for (let i = 0; i < events.length; i += chunkSize) {
    const chunk = events.slice(i, i + chunkSize);
    const sink = new SplunkHecSink({
      url: splunk.hecUrl,
      token,
      index: splunk.index,
      ack: splunk.ack,
      batchSize: chunkSize,
      log: () => {},
      ...sinkOptions,
    });
    for (const e of chunk) sink.emit(e);
    await sink.close();
    if (!sink.ok()) {
      return { sent, error: sink.health().lastError ?? `the ${splunk.index} index did not accept the events` };
    }
    sent.push(...chunk.map((e) => e.event_id));
  }
  return { sent, error: null };
}
