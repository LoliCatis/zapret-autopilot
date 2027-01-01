#!/bin/sh
# Собирает ZapretVPN.app для Маков на Apple и Intel. Запускать на Маке из папки vpnapp.
set -e
export CGO_ENABLED=1 CGO_LDFLAGS="-framework UniformTypeIdentifiers" MACOSX_DEPLOYMENT_TARGET=11.0
A=out/ZapretVPN.app/Contents
rm -rf out; mkdir -p $A/MacOS $A/Resources tmp
for a in arm64 amd64; do GOARCH=$a go build -trimpath -tags desktop,production -ldflags "-s -w" -o tmp/app-$a .; done
lipo -create -output $A/MacOS/ZapretVPN tmp/app-arm64 tmp/app-amd64
cp build/Info.plist $A/; cp build/icon.icns $A/Resources/
codesign --force --deep -s - out/ZapretVPN.app
ditto -c -k --keepParent out/ZapretVPN.app out/ZapretVPN-Mac.zip
