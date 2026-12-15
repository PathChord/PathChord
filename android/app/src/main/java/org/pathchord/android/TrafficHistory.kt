package org.pathchord.android

internal const val CHART_WINDOW_MS = 30_000L

internal data class Rate(val time: Long, val upload: Long, val download: Long)

/** Only cumulative payload counters enter the chart. Never store connection metadata here. */
internal class TrafficHistory(
    private val time: Long,
    private val sent: Long,
    private val received: Long,
    val rates: List<Rate> = emptyList(),
) {
    fun sample(now: Long, up: Long, down: Long): TrafficHistory {
        val elapsed = now - time
        if (elapsed !in 1..3000L || up < sent || down < received) return TrafficHistory(now, up, down)
        fun perSecond(delta: Long) = (delta.toDouble() * 1000 / elapsed).toLong()
        val point = Rate(now, perSecond(up - sent), perSecond(down - received))
        val recent = rates.dropWhile { it.time < now - CHART_WINDOW_MS }.takeLast(30)
        return TrafficHistory(now, up, down, recent + point)
    }
}
