<?php

declare(strict_types=1);

namespace MyTraceLight\HttpClient;

use MyTraceLight\Options;

interface HttpClientInterface
{
    public function sendRequest(Request $request, Options $options): Response;
}
