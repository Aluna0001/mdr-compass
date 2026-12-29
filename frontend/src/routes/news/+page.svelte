<script lang="ts">
  import type { NewsItem } from '$lib/types'
  import { getNews, isLoggedOut } from '$lib/api'

  let news = $state<NewsItem[]>([])
  let loading = $state(true)
  let failed = $state(false)

  async function loadNews() {
    loading = true
    failed = false
    try {
      news = await getNews()
    } catch {
      // Sessions end when the backend restarts. Reloading shows the login page.
      if (await isLoggedOut()) {
        location.reload()
        return
      }
      failed = true
    }
    loading = false
  }

  function formatDate(pubDate: string): string {
    const date = new Date(pubDate)
    return isNaN(date.getTime())
      ? pubDate
      : date.toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' })
  }

  loadNews()
</script>

<div class="news-bg">
  <div class="news">
    <header class="news-header">
      <h1>Security News</h1>
      <p class="subtitle">Latest headlines from The Hacker News.</p>
    </header>

    {#if loading}
      <p class="status">Loading news...</p>
    {:else if failed}
      <p class="status">Could not load the news. <button class="retry" onclick={loadNews}>Try again</button></p>
    {:else if news.length === 0}
      <p class="status">No news available right now.</p>
    {:else}
      <ul class="news-list">
        {#each news as item}
          <li class="news-item">
            <a href={item.link} target="_blank" rel="noopener noreferrer">
              <span class="news-title">{item.title}</span>
              <span class="news-date">{formatDate(item.pubDate)}</span>
            </a>
          </li>
        {/each}
      </ul>
    {/if}
  </div>
</div>

<style>
  .news-bg {
    min-height: calc(100vh - 48px);
    background-image: linear-gradient(rgba(13, 17, 23, 0.88), rgba(13, 17, 23, 0.92)), url('/cyber.jpg');
    background-size: cover;
    background-position: center;
  }
  .news {
    max-width: 800px;
    margin: 0 auto;
    padding: 32px;
  }
  .news-header {
    margin-bottom: 24px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
  }
  h1 {
    font-size: 24px;
    font-weight: 600;
    color: var(--text-primary);
  }
  .subtitle {
    margin-top: 4px;
    font-size: 14px;
    color: var(--text-secondary);
  }
  .retry {
    background: none;
    border: none;
    padding: 0;
    font: inherit;
    color: var(--ring);
    cursor: pointer;
  }
  .status {
    color: var(--text-muted);
    font-size: 14px;
    padding: 24px 0;
  }
  .news-list {
    list-style: none;
  }
  .news-item {
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--bg-card);
    margin-bottom: 8px;
  }
  .news-item a {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 14px 16px;
    text-decoration: none;
  }
  .news-item:hover {
    border-color: var(--ring);
  }
  .news-title {
    font-size: 14px;
    font-weight: 500;
    color: var(--text-primary);
  }
  .news-date {
    font-size: 12px;
    color: var(--text-muted);
  }
  @media (max-width: 768px) {
    .news {
      padding: 16px;
    }
  }
</style>