package org.pathchord.android

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import org.pathchord.android.IngressVpnService.Status

class MainActivity : Activity() {
    private lateinit var label: TextView
    private lateinit var start: Button
    private lateinit var stop: Button
    private var denied = false

    private val refresh = object : Runnable {
        override fun run() {
            val state = IngressVpnService.status
            label.setText(when (state) {
                Status.STARTING -> R.string.starting
                Status.STOPPING -> R.string.stopping
                Status.ACTIVE -> R.string.active
                Status.FAILED -> R.string.failed
                Status.DENIED -> R.string.denied
                Status.STOPPED -> if (denied) R.string.denied else R.string.inactive
            })
            stop.isEnabled = state == Status.STARTING || state == Status.ACTIVE
            start.isEnabled = !stop.isEnabled && state != Status.STOPPING
            label.postDelayed(this, 500)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        label = TextView(this)
        start = Button(this).apply {
            setText(R.string.start)
            setOnClickListener {
                val consent = VpnService.prepare(this@MainActivity)
                if (consent != null) startActivityForResult(consent, 1) else startVpn()
            }
        }
        stop = Button(this).apply {
            setText(R.string.stop)
            setOnClickListener {
                startService(Intent(this@MainActivity, IngressVpnService::class.java)
                    .setAction(IngressVpnService.STOP))
            }
        }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            addView(TextView(context).apply {
                setText(R.string.app_name)
                textSize = 24f
            })
            addView(TextView(context).apply {
                setText(R.string.profile_notice)
                gravity = Gravity.CENTER
            })
            addView(label)
            addView(start)
            addView(stop)
        })
    }

    override fun onResume() {
        super.onResume()
        refresh.run()
    }

    override fun onPause() {
        label.removeCallbacks(refresh)
        super.onPause()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 1) {
            denied = resultCode != RESULT_OK
            if (!denied) startVpn()
        }
    }

    private fun startVpn() {
        denied = false
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 2)
        }
        startForegroundService(Intent(this, IngressVpnService::class.java)
            .setAction(IngressVpnService.START))
    }
}
