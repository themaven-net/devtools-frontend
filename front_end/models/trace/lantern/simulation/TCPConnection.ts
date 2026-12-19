// Copyright 2024 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import type {ConnectionTiming} from './SimulationTimingMap.js';

interface DownloadOptions {
  dnsResolutionTime?: number;
  timeAlreadyElapsed?: number;
  maximumTimeToElapse?: number;
  /**
   * Concurrent-stream mode only. Overrides the connection's own warmed state for this request. A request that
   * shares a connection another stream is already establishing (or has established) does not pay the handshake.
   */
  warmed?: boolean;
  /**
   * Concurrent-stream mode only. Milliseconds from the start of this request until the connection (being
   * established by an earlier stream) can carry it. Added to the time to first byte.
   */
  connectionReadyDelay?: number;
  /**
   * Concurrent-stream mode only. Congestion window (in segments) this stream starts from. Defaults to the
   * connection's own window. Each stream grows its own window so that streams do not overwrite each other's
   * state while they are simulated in parallel.
   */
  congestionWindow?: number;
}

interface DownloadResults {
  roundTrips: number;
  timeElapsed: number;
  bytesDownloaded: number;
  extraBytesDownloaded: number;
  congestionWindow: number;
  connectionTiming: ConnectionTiming;
}

const INITIAL_CONGESTION_WINDOW = 10;
const TCP_SEGMENT_SIZE = 1460;

class TCPConnection {
  warmed: boolean;
  ssl: boolean;
  multiplexed: boolean;
  /**
   * True when more than one request stream may share this (multiplexed) connection at once. See
   * `Options.multiplexedStreamsPerConnection`. When set, the legacy H2 compensations for serialized requests
   * (zero time-to-first-byte on warm connections, overflow byte credits) are disabled, because concurrent
   * streams each pay their own request latency and share bandwidth explicitly.
   */
  concurrentStreams: boolean;
  rtt: number;
  throughput: number;
  serverLatency: number;
  _congestionWindow: number;
  h2OverflowBytesDownloaded: number;

  constructor(rtt: number, throughput: number, serverLatency = 0, ssl = true, multiplexed = false) {
    this.warmed = false;
    this.ssl = ssl;
    this.multiplexed = multiplexed;
    this.concurrentStreams = false;
    this.rtt = rtt;
    this.throughput = throughput;
    this.serverLatency = serverLatency;
    this._congestionWindow = INITIAL_CONGESTION_WINDOW;
    this.h2OverflowBytesDownloaded = 0;
  }

  static maximumSaturatedConnections(rtt: number, availableThroughput: number): number {
    const roundTripsPerSecond = 1000 / rtt;
    const bytesPerRoundTrip = TCP_SEGMENT_SIZE;
    const bytesPerSecond = roundTripsPerSecond * bytesPerRoundTrip;
    const minimumThroughputRequiredPerRequest = bytesPerSecond * 8;
    return Math.floor(availableThroughput / minimumThroughputRequiredPerRequest);
  }

  computeMaximumCongestionWindowInSegments(): number {
    const bytesPerSecond = this.throughput / 8;
    const secondsPerRoundTrip = this.rtt / 1000;
    const bytesPerRoundTrip = bytesPerSecond * secondsPerRoundTrip;
    return Math.floor(bytesPerRoundTrip / TCP_SEGMENT_SIZE);
  }

  setThroughput(throughput: number): void {
    this.throughput = throughput;
  }

  setCongestionWindow(congestion: number): void {
    this._congestionWindow = congestion;
  }

  setWarmed(warmed: boolean): void {
    this.warmed = warmed;
  }

  /** Only meaningful for multiplexed connections; ignored otherwise. */
  setConcurrentStreams(concurrentStreams: boolean): void {
    this.concurrentStreams = this.multiplexed && concurrentStreams;
  }

  /**
   * Time from the start of a request on a cold connection until the connection can carry that request:
   * DNS, the TCP handshake round trip, and the TLS round trip when applicable. This is the handshake part of
   * the cold-path time to first byte in `simulateDownloadUntil` (everything before the request itself).
   */
  computeHandshakeDuration(dnsResolutionTime = 0): number {
    return dnsResolutionTime + this.rtt + (this.ssl ? this.rtt : 0);
  }

  isMultiplexed(): boolean {
    return this.multiplexed;
  }

  get congestionWindow(): number {
    return this._congestionWindow;
  }

  /**
   * Sets the number of excess bytes that are available to this connection on future downloads, only
   * applies to multiplexed (H2/H3) connections.
   */
  setH2OverflowBytesDownloaded(bytes: number): void {
    // Overflow credits compensate for requests being serialized on a multiplexed connection. With concurrent
    // streams there is nothing to compensate for, so the credit is never recorded.
    if (!this.multiplexed || this.concurrentStreams) {
      return;
    }
    this.h2OverflowBytesDownloaded = bytes;
  }

  clone(): TCPConnection {
    return Object.assign(new TCPConnection(this.rtt, this.throughput), this);
  }

  /**
   * Simulates a network download of a particular number of bytes over an optional maximum amount of time
   * and returns information about the ending state.
   *
   * See https://hpbn.co/building-blocks-of-tcp/#three-way-handshake and
   *  https://hpbn.co/transport-layer-security-tls/#tls-handshake for details.
   */
  simulateDownloadUntil(bytesToDownload: number, options?: DownloadOptions): DownloadResults {
    const {timeAlreadyElapsed = 0, maximumTimeToElapse = Infinity, dnsResolutionTime = 0} = options || {};

    // The per-request overrides only apply in concurrent-stream mode. Otherwise the connection's own state is
    // the single source of truth, exactly as before.
    const concurrent = this.concurrentStreams;
    const warmed = concurrent && options?.warmed !== undefined ? options.warmed : this.warmed;
    const connectionReadyDelay = concurrent ? options?.connectionReadyDelay ?? 0 : 0;
    const startingCongestionWindow =
        concurrent && options?.congestionWindow !== undefined ? options.congestionWindow : this._congestionWindow;

    if (this.multiplexed) {
      bytesToDownload -= this.h2OverflowBytesDownloaded;
    }
    const twoWayLatency = this.rtt;
    const oneWayLatency = twoWayLatency / 2;
    const maximumCongestionWindow = this.computeMaximumCongestionWindowInSegments();

    let handshakeAndRequest = oneWayLatency;
    if (!warmed) {
      handshakeAndRequest =
          // DNS lookup
          dnsResolutionTime +
          // SYN
          oneWayLatency +
          // SYN ACK
          oneWayLatency +
          // ACK + initial request
          oneWayLatency +
          // ClientHello/ServerHello assuming TLS False Start is enabled (https://istlsfastyet.com/#server-performance).
          (this.ssl ? twoWayLatency : 0);
    }

    let roundTrips = Math.ceil(handshakeAndRequest / twoWayLatency);
    let timeToFirstByte = connectionReadyDelay + handshakeAndRequest + this.serverLatency + oneWayLatency;
    // Legacy H2 modeling: requests are serialized, so a warm connection is assumed to have had the next request
    // in flight already. Concurrent streams do not get this discount: each one pays its own request round trip
    // and server response time (in parallel with the others).
    if (warmed && this.multiplexed && !concurrent) {
      timeToFirstByte = 0;
    }

    const timeElapsedForTTFB = Math.max(timeToFirstByte - timeAlreadyElapsed, 0);
    const maximumDownloadTimeToElapse = maximumTimeToElapse - timeElapsedForTTFB;

    let congestionWindow = Math.min(startingCongestionWindow, maximumCongestionWindow);
    let totalBytesDownloaded = 0;
    if (timeElapsedForTTFB > 0) {
      totalBytesDownloaded = congestionWindow * TCP_SEGMENT_SIZE;
    } else {
      roundTrips = 0;
    }

    let downloadTimeElapsed = 0;
    let bytesRemaining = bytesToDownload - totalBytesDownloaded;
    while (bytesRemaining > 0 && downloadTimeElapsed <= maximumDownloadTimeToElapse) {
      roundTrips++;
      downloadTimeElapsed += twoWayLatency;
      congestionWindow = Math.max(Math.min(maximumCongestionWindow, congestionWindow * 2), 1);

      const bytesDownloadedInWindow = congestionWindow * TCP_SEGMENT_SIZE;
      totalBytesDownloaded += bytesDownloadedInWindow;
      bytesRemaining -= bytesDownloadedInWindow;
    }

    const timeElapsed = timeElapsedForTTFB + downloadTimeElapsed;
    const extraBytesDownloaded =
        this.multiplexed && !concurrent ? Math.max(totalBytesDownloaded - bytesToDownload, 0) : 0;
    const bytesDownloaded = Math.max(Math.min(totalBytesDownloaded, bytesToDownload), 0);

    let connectionTiming: ConnectionTiming;
    if (!warmed) {
      connectionTiming = {
        dnsResolutionTime,
        connectionTime: handshakeAndRequest - dnsResolutionTime,
        sslTime: this.ssl ? twoWayLatency : undefined,
        timeToFirstByte,
      };
    } else if (this.multiplexed) {
      // TODO: timing information currently difficult to model for warm h2/h3 connections.
      connectionTiming = {
        timeToFirstByte,
      };
    } else {
      connectionTiming = {
        connectionTime: handshakeAndRequest,
        timeToFirstByte,
      };
    }

    return {
      roundTrips,
      timeElapsed,
      bytesDownloaded,
      extraBytesDownloaded,
      congestionWindow,
      connectionTiming,
    };
  }
}

export {TCPConnection};
