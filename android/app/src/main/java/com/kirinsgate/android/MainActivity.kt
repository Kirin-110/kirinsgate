package com.kirinsgate.android

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.kirinsgate.android.ui.KirinsGateApp
import com.kirinsgate.android.ui.KirinsGateTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            KirinsGateTheme {
                KirinsGateApp()
            }
        }
    }
}
