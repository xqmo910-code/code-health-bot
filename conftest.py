"""pytest yapılandırması — proje kökünü Python path'e ekle."""
import os
import sys

# Proje kökünü path'e ekle (import'lar çalışsın)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
