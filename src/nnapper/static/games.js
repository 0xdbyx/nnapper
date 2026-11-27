/* Optional, local games. The scan controller does not depend on this module. */
(function (root, factory) {
  "use strict";
  const games = factory();
  if (typeof module === "object" && module.exports) module.exports = games;
  else if (root.document) games.mount(root.document);
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  function slide(line) {
    const tiles = line.filter(Boolean), result = [], merged = [];
    let score = 0;
    for (let index = 0; index < tiles.length; index++) {
      if (tiles[index] === tiles[index + 1]) {
        const value = tiles[index] * 2; result.push(value); merged.push(result.length - 1);
        score += value; index++;
      } else result.push(tiles[index]);
    }
    while (result.length < 4) result.push(0);
    return { line: result, score, merged };
  }

  function canMove(board) {
    return board.some((tile, index) => !tile || index % 4 < 3 && tile === board[index + 1]
      || index < 12 && tile === board[index + 4]);
  }

  class Game2048 {
    constructor(random = Math.random) { this.random = random; this.reset(); }
    reset() {
      this.board = Array(16).fill(0); this.score = 0; this.won = false;
      this.continued = false; this.over = false; this.moves = 0; this.lastSpawn = -1;
      this.spawn(); this.spawn();
    }
    spawn() {
      const empty = this.board.map((value, index) => value ? -1 : index).filter(index => index !== -1);
      if (!empty.length) return false;
      const index = empty[Math.floor(this.random() * empty.length)];
      this.board[index] = this.random() < .9 ? 2 : 4; this.lastSpawn = index;
      return true;
    }
    move(direction) {
      if (!['left', 'right', 'up', 'down'].includes(direction) || this.over || this.won && !this.continued) return false;
      const next = this.board.slice(); let score = 0;
      for (let row = 0; row < 4; row++) {
        let indexes = Array.from({ length: 4 }, (_, col) => direction === 'left' || direction === 'right' ? row * 4 + col : col * 4 + row);
        if (direction === 'right' || direction === 'down') indexes.reverse();
        const moved = slide(indexes.map(index => this.board[index]));
        indexes.forEach((index, col) => { next[index] = moved.line[col]; }); score += moved.score;
      }
      if (next.every((tile, index) => tile === this.board[index])) { this.over = !canMove(this.board); return false; }
      this.board = next; this.score += score; this.moves++; this.spawn();
      this.won = this.won || this.board.some(value => value >= 2048); this.over = !canMove(this.board);
      return true;
    }
    continue() { if (this.won && !this.over) this.continued = true; }
  }

  const SUITS = ['♠', '♥', '♦', '♣'];
  function shuffledShoe(random = Math.random) {
    const cards = [];
    for (let deck = 0; deck < 6; deck++) for (const suit of SUITS) {
      for (let rank = 1; rank <= 13; rank++) cards.push({ rank, suit });
    }
    for (let index = cards.length - 1; index > 0; index--) {
      const other = Math.floor(random() * (index + 1));
      [cards[index], cards[other]] = [cards[other], cards[index]];
    }
    return cards;
  }
  function handValue(cards) {
    let total = 0, aces = 0;
    for (const card of cards) {
      if (card.rank === 1) { total += 11; aces++; }
      else total += Math.min(card.rank, 10);
    }
    while (total > 21 && aces) { total -= 10; aces--; }
    return { total, soft: aces > 0, blackjack: cards.length === 2 && total === 21 };
  }
  class Blackjack {
    constructor(random = Math.random) {
      this.random = random; this.balance = 1000; this.shoe = shuffledShoe(random);
      this.player = []; this.dealer = []; this.bet = 0; this.phase = 'idle';
      this.message = 'Place a bet to deal a hand.'; this.outcome = '';
    }
    draw() { return this.shoe.pop(); }
    deal(amount) {
      if (this.phase === 'playing') return false;
      if (!Number.isInteger(amount) || amount < 1 || amount > this.balance) {
        this.message = 'Choose a whole-chip bet between 1 and your chip balance.'; return false;
      }
      // Refill between hands. More than enough cards remain for either hand.
      if (this.shoe.length < 52) this.shoe = shuffledShoe(this.random);
      this.balance -= amount; this.bet = amount; this.phase = 'playing'; this.outcome = '';
      this.player = [this.draw()]; this.dealer = [this.draw()];
      this.player.push(this.draw()); this.dealer.push(this.draw());
      this.message = 'Hit, stand, or double.';
      const player = handValue(this.player), dealer = handValue(this.dealer);
      if (player.blackjack && dealer.blackjack) this.settle('push', 'Both have blackjack. Your bet is returned.');
      else if (player.blackjack) this.settle('blackjack', 'Blackjack! Pays 3:2.');
      else if (dealer.blackjack) this.settle('loss', 'Dealer has blackjack.');
      return true;
    }
    settle(outcome, message) {
      if (this.phase !== 'playing') return false;
      this.phase = 'settled'; this.outcome = outcome; this.message = message;
      const payout = outcome === 'blackjack' ? 2.5 : outcome === 'win' ? 2 : outcome === 'push' ? 1 : 0;
      this.balance += this.bet * payout;
      return true;
    }
    hit() {
      if (this.phase !== 'playing') return false;
      this.player.push(this.draw()); const total = handValue(this.player).total;
      if (total > 21) this.settle('loss', 'Bust. Dealer wins.');
      else if (total === 21) this.stand();
      else this.message = 'Hit or stand.';
      return true;
    }
    stand() {
      if (this.phase !== 'playing') return false;
      while (handValue(this.dealer).total < 17) this.dealer.push(this.draw());
      const player = handValue(this.player).total, dealer = handValue(this.dealer).total;
      if (dealer > 21) this.settle('win', 'Dealer busts. You win.');
      else if (player > dealer) this.settle('win', 'You win.');
      else if (player < dealer) this.settle('loss', 'Dealer wins.');
      else this.settle('push', 'Push. Your bet is returned.');
      return true;
    }
    canDouble() { return this.phase === 'playing' && this.player.length === 2 && this.balance >= this.bet; }
    double() {
      if (!this.canDouble()) return false;
      this.balance -= this.bet; this.bet *= 2; this.player.push(this.draw());
      if (handValue(this.player).total > 21) this.settle('loss', 'Bust after doubling. Dealer wins.');
      else this.stand();
      return true;
    }
    resetChips() {
      if (this.phase === 'playing') return false;
      this.balance = 1000; this.player = []; this.dealer = []; this.bet = 0;
      this.phase = 'idle'; this.outcome = ''; this.message = 'Chips reset. Place a bet to deal.';
      return true;
    }
  }

  function mount(doc) {
    const $ = id => doc.getElementById(id), toggle = $('game-toggle');
    if (!toggle) return;
    let enabled = false, selected = '2048', puzzle = null, cards = null, pointer = null;
    const panel = $('game-panel'), board = $('board-2048');
    const amount = value => value.toLocaleString(undefined, { maximumFractionDigits: 1 });
    const node = (tag, cls, text) => { const value = doc.createElement(tag); value.className = cls; if (text !== undefined) value.textContent = text; return value; };

    function render2048() {
      if (!puzzle) puzzle = new Game2048();
      board.replaceChildren();
      puzzle.board.forEach((value, index) => {
        const tile = node('div', 'game-tile' + (value ? ' tile-' + Math.min(value, 4096) : '') + (value >= 1024 ? ' large-value' : ''), value || '');
        tile.setAttribute('aria-label', value ? String(value) : 'Empty');
        tile.dataset.index = String(index); board.appendChild(tile);
      });
      $('score-2048').textContent = amount(puzzle.score);
      $('continue-2048').hidden = !puzzle.won || puzzle.continued || puzzle.over;
      $('message-2048').textContent = puzzle.over ? 'No more moves. Start a new game?' : puzzle.won && !puzzle.continued ? '2048! Nicely done. Keep playing?' : 'Use arrow keys, swipe, or the buttons below.';
      board.setAttribute('aria-label', '2048 board. Score ' + puzzle.score + '. Use arrow keys, swipe, or the direction buttons.');
    }
    function move(direction) {
      if (!enabled || selected !== '2048' || doc.hidden) return;
      if (puzzle.move(direction) || puzzle.over) render2048();
    }
    function renderHand(id, hand, hideHole) {
      const container = $(id); container.replaceChildren();
      if (!hand.length) {
        const empty = node('span', 'playing-card card-placeholder', '—'); empty.setAttribute('aria-label', 'No cards dealt'); container.appendChild(empty); return;
      }
      hand.forEach((card, index) => {
        if (hideHole && index === 1) {
          const back = node('span', 'playing-card card-back'); back.setAttribute('aria-label', 'Face-down card'); container.appendChild(back); return;
        }
        const rank = ({ 1: 'A', 11: 'J', 12: 'Q', 13: 'K' })[card.rank] || String(card.rank);
        const suitName = ({ '♠': 'Spades', '♥': 'Hearts', '♦': 'Diamonds', '♣': 'Clubs' })[card.suit] || 'Unknown';
        const element = node('span', 'playing-card' + (suitName === 'Hearts' || suitName === 'Diamonds' ? ' red-card' : ''));
        element.setAttribute('aria-label', rank + ' of ' + suitName);
        // Traditional playing-card suits are meaningful game symbols; keep accessible suit names.
        element.append(node('strong', 'card-rank', rank), node('span', 'card-suit', card.suit));
        container.appendChild(element);
      });
    }
    function renderBlackjack() {
      if (!cards) cards = new Blackjack();
      const playing = cards.phase === 'playing';
      $('blackjack-balance').textContent = amount(cards.balance);
      $('blackjack-message').textContent = cards.message + (cards.bet && cards.phase !== 'idle' ? ' Bet: ' + amount(cards.bet) + '.' : '');
      $('blackjack-message').className = 'game-message' + (cards.outcome === 'win' || cards.outcome === 'blackjack' ? ' won' : cards.outcome === 'loss' ? ' lost' : '');
      renderHand('dealer-hand', cards.dealer, playing); renderHand('player-hand', cards.player, false);
      $('dealer-total').textContent = !cards.dealer.length ? '—' : playing ? handValue([cards.dealer[0]]).total + ' + ?' : String(handValue(cards.dealer).total);
      $('player-total').textContent = cards.player.length ? String(handValue(cards.player).total) : '—';
      $('blackjack-deal').disabled = playing || cards.balance < 1;
      $('blackjack-deal').textContent = cards.phase === 'idle' ? 'Deal' : 'Deal again';
      $('blackjack-bet').disabled = playing; $('blackjack-bet').max = String(Math.floor(cards.balance));
      $('blackjack-hit').disabled = !playing; $('blackjack-stand').disabled = !playing;
      $('blackjack-double').disabled = !cards.canDouble(); $('blackjack-reset').disabled = playing;
      if (cards.balance < 1 && !playing) $('blackjack-message').textContent += ' Reset chips under Rules & chips to play again.';
    }
    function select() {
      selected = $('game-select').value;
      if (selected !== 'blackjack') selected = '2048';
      $('game-2048').hidden = selected !== '2048'; $('game-blackjack').hidden = selected !== 'blackjack';
      if (enabled) { if (selected === '2048') render2048(); else renderBlackjack(); }
    }
    function setEnabled(value) {
      enabled = !!value; pointer = null;
      toggle.setAttribute('aria-checked', String(enabled)); panel.hidden = !enabled;
      $('app-layout').classList.toggle('with-game', enabled);
      if (enabled) select();
    }
    toggle.addEventListener('click', () => setEnabled(!enabled));
    $('hide-game').addEventListener('click', () => { setEnabled(false); toggle.focus(); });
    $('game-select').addEventListener('change', select);
    $('restart-2048').addEventListener('click', () => { puzzle.reset(); render2048(); board.focus(); });
    $('continue-2048').addEventListener('click', () => { puzzle.continue(); render2048(); board.focus(); });
    for (const direction of ['up', 'left', 'down', 'right']) $('move-' + direction).addEventListener('click', () => { move(direction); board.focus(); });
    board.addEventListener('keydown', event => {
      const direction = { ArrowUp: 'up', ArrowDown: 'down', ArrowLeft: 'left', ArrowRight: 'right' }[event.key];
      if (!direction || !enabled || selected !== '2048' || doc.hidden || event.ctrlKey || event.altKey || event.metaKey) return;
      event.preventDefault(); move(direction);
    });
    board.addEventListener('pointerdown', event => {
      if (event.button !== 0 || !enabled || selected !== '2048') return;
      pointer = { x: event.clientX, y: event.clientY, id: event.pointerId }; board.focus();
      if (board.setPointerCapture) board.setPointerCapture(event.pointerId);
    });
    board.addEventListener('pointerup', event => {
      if (!pointer || pointer.id !== event.pointerId) return;
      const dx = event.clientX - pointer.x, dy = event.clientY - pointer.y; pointer = null;
      if (Math.max(Math.abs(dx), Math.abs(dy)) < 20) return;
      move(Math.abs(dx) > Math.abs(dy) ? dx > 0 ? 'right' : 'left' : dy > 0 ? 'down' : 'up');
    });
    board.addEventListener('pointercancel', () => { pointer = null; });
    $('blackjack-deal').addEventListener('click', () => { if (!enabled || selected !== 'blackjack') return; cards.deal(Number($('blackjack-bet').value)); renderBlackjack(); });
    for (const action of ['hit', 'stand', 'double']) $('blackjack-' + action).addEventListener('click', () => {
      if (!enabled || selected !== 'blackjack') return; cards[action](); renderBlackjack();
    });
    $('blackjack-reset').addEventListener('click', () => { if (cards && cards.resetChips()) renderBlackjack(); });
    doc.addEventListener('visibilitychange', () => { pointer = null; });
    if (typeof window !== 'undefined') window.addEventListener('blur', () => { pointer = null; });
    // Never restore this preference: every new page starts in the scan-only view.
    setEnabled(false);
  }

  return { slide, canMove, Game2048, handValue, shuffledShoe, Blackjack, mount };
});
