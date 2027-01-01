---
layout: default
title: Introduction
---

# Introduction

[![Author](http://img.shields.io/badge/author-@alexbilbie-red.svg?style=flat-square)](https://twitter.com/alexbilbie)
[![Source Code](http://img.shields.io/badge/source-thephpleague%2Foauth2--server-blue.svg?style=flat-square)](https://github.com/thephpleague/oauth2-server)
[![Software License](https://img.shields.io/badge/license-MIT-brightgreen.svg?style=flat-square)](https://github.com/thephpleague/oauth2-server/blob/master/LICENSE)
[![Total Downloads](https://img.shields.io/packagist/dt/league/oauth2-server.svg?style=flat-square)](https://packagist.org/packages/league/oauth2-server)

`league/oauth2-server` is a standards compliant implementation of an [OAuth 2.0](https://tools.ietf.org/html/rfc6749) authorization server written in PHP which makes working with OAuth 2.0 trivial. You can easily configure an OAuth 2.0 server to protect your API with access tokens, or allow clients to request new access tokens and refresh them.

Out of the box it supports the following grants:

* Authorization code grant
* Implicit grant
* Client credentials grant
* Resource owner password credentials grant
* Refresh grant
* Device authorization grant
* Token exchange grant (unreleased version of this fork)

You can also write your own [custom grants](/authorization-server/custom-grants/).

The following RFCs are implemented. See [Supported RFCs and PSRs](/supported-standards/) for what is covered and how to enable it.

* [RFC6749 "OAuth 2.0"](https://tools.ietf.org/html/rfc6749)
* [RFC6750 "The OAuth 2.0 Authorization Framework: Bearer Token Usage"](https://tools.ietf.org/html/rfc6750)
* [RFC7519 "JSON Web Token (JWT)"](https://tools.ietf.org/html/rfc7519)
* [RFC7636 "Proof Key for Code Exchange by OAuth Public Clients"](https://tools.ietf.org/html/rfc7636)
* [RFC8252 "OAuth 2.0 for Native Apps"](https://tools.ietf.org/html/rfc8252) (only the ports of loopback redirect URIs)
* [RFC8628 "OAuth 2.0 Device Authorization Grant"](https://tools.ietf.org/html/rfc8628)

The [unreleased version](/installation/#the-unreleased-version) of this fork adds:

* [RFC7009 "OAuth 2.0 Token Revocation"](https://tools.ietf.org/html/rfc7009)
* [RFC7523 "JSON Web Token (JWT) Profile for OAuth 2.0 Client Authentication and Authorization Grants"](https://tools.ietf.org/html/rfc7523), updated by [RFC10070](https://www.rfc-editor.org/rfc/rfc10070) (only client authentication)
* [RFC7662 "OAuth 2.0 Token Introspection"](https://tools.ietf.org/html/rfc7662)
* [RFC8414 "OAuth 2.0 Authorization Server Metadata"](https://tools.ietf.org/html/rfc8414)
* [RFC8693 "OAuth 2.0 Token Exchange"](https://tools.ietf.org/html/rfc8693)
* [RFC8707 "Resource Indicators for OAuth 2.0"](https://tools.ietf.org/html/rfc8707)
* [RFC9068 "JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens"](https://tools.ietf.org/html/rfc9068)
* [RFC9126 "OAuth 2.0 Pushed Authorization Requests"](https://tools.ietf.org/html/rfc9126)
* [RFC9207 "OAuth 2.0 Authorization Server Issuer Identification"](https://tools.ietf.org/html/rfc9207)
* [RFC9449 "OAuth 2.0 Demonstrating Proof of Possession (DPoP)"](https://tools.ietf.org/html/rfc9449)
* [RFC9470 "OAuth 2.0 Step Up Authentication Challenge Protocol"](https://tools.ietf.org/html/rfc9470)
* [RFC9700 "Best Current Practice for OAuth 2.0 Security"](https://www.rfc-editor.org/rfc/rfc9700) (authorization server measures, some of them opt-in)
* [RFC9728 "OAuth 2.0 Protected Resource Metadata"](https://tools.ietf.org/html/rfc9728)

This library was created by Alex Bilbie. Find him on X at [@alexbilbie](https://x.com/alexbilbie).

## Changelog

Please see the [project's changelog](https://github.com/thephpleague/oauth2-server/blob/master/CHANGELOG.md) for a complete history of changes to this library.

The latest release is [![GitHub tag](https://img.shields.io/github/tag/thephpleague/oauth2-server.svg)](https://github.com/thephpleague/oauth2-server/releases)

## Support

Please ask questions on the [Github issues page](https://github.com/thephpleague/oauth2-server/issues).
