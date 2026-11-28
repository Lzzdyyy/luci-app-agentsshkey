'use strict';
'require view';
'require ui';
'require rpc';

var callList = rpc.declare({ object: 'agentsshkey', method: 'list' });
var callCreate = rpc.declare({ object: 'agentsshkey', method: 'create', params: [ 'label', 'lifetime' ] });
var callRevoke = rpc.declare({ object: 'agentsshkey', method: 'revoke', params: [ 'id' ] });

function fmt(ts) {
  if (!ts) return '—';
  return new Date(ts * 1000).toLocaleString();
}

return view.extend({
  load: function() {
    return callList().then(function(res) {
      if (res && res.error) throw new Error(res.error);
      return res || { keys: [] };
    });
  },

  statusBadge: function(status) {
    var map = { active: 'label label-success', expired: 'label label-warning', revoked: 'label' };
    return E('span', { 'class': map[status] || 'label' }, [ status ]);
  },

  render: function(data) {
    var self = this;
    var rows = (data && data.keys) || [];
    var container = E('div', { 'class': 'cbi-map' });

    function reload() {
      return self.load().then(function(updated) {
        var fresh = self.render(updated);
        container.parentNode.replaceChild(fresh, container);
      }).catch(function(e) {
        ui.addNotification(null, E('p', {}, [ e.message ]), 'error');
      });
    }

    function revokeButton(key) {
      var btn = E('button', { 'class': 'btn cbi-button-negative' }, [ _('Revoke') ]);
      btn.disabled = key.status !== 'active';
      btn.addEventListener('click', function() {
        ui.showModal(_('Revoke SSH key?'), [
          E('p', {}, [ _('New SSH connections using this key will be refused. Existing sessions are not disconnected.') ]),
          E('div', { 'class': 'right' }, [
            E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
            E('button', { 'class': 'btn cbi-button-negative', 'click': function() {
              callRevoke(key.id).then(function(res) {
                if (res && res.error) throw new Error(res.error);
                ui.hideModal();
                return reload();
              }).catch(function(e) {
                ui.addNotification(null, E('p', {}, [ e.message ]), 'error');
              });
            } }, [ _('Revoke') ])
          ])
        ]);
      });
      return btn;
    }

    function createButton() {
      var btn = E('button', { 'class': 'btn cbi-button-action' }, [ _('Create SSH key') ]);
      btn.addEventListener('click', function() {
        var label = E('input', { 'class': 'cbi-input-text', 'placeholder': 'backup-agent' });
        var lifetime = E('select', { 'class': 'cbi-input-select' }, [
          E('option', { 'value': '86400' }, [ _('1 day') ]),
          E('option', { 'value': '604800' }, [ _('7 days') ]),
          E('option', { 'value': '2592000' }, [ _('30 days') ]),
          E('option', { 'value': '7776000' }, [ _('90 days') ]),
          E('option', { 'value': '31536000' }, [ _('365 days') ])
        ]);
        ui.showModal(_('Create SSH key'), [
          E('div', { 'class': 'alert-message warning' }, [ _('The private key is shown only once in this browser session. Use HTTPS if the router is reachable over a network.') ]),
          E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, [ _('Name / purpose') ]), label ]),
          E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, [ _('Valid for') ]), lifetime ]),
          E('div', { 'class': 'right' }, [
            E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
            E('button', { 'class': 'btn cbi-button-action', 'click': function() {
              callCreate(label.value, lifetime.value).then(function(res) {
                if (res && res.error) throw new Error(res.error);
                var secret = E('textarea', { 'readonly': '', 'rows': '9', 'class': 'cbi-input-text', 'style': 'width:100%;font-family:monospace' }, [ res.private_key ]);
                ui.showModal(_('Copy the private key now'), [
                  E('div', { 'class': 'alert-message warning' }, [ _('This is the only time the private key can be displayed. The router keeps only the public key.') ]),
                  secret,
                  E('div', { 'class': 'right' }, [
                    E('button', { 'class': 'btn cbi-button-action', 'click': function() {
                      if (navigator.clipboard && navigator.clipboard.writeText)
                        navigator.clipboard.writeText(res.private_key).catch(function() { secret.focus(); secret.select(); });
                      else { secret.focus(); secret.select(); }
                    } }, [ _('Copy private key') ]),
                    E('button', { 'class': 'btn', 'click': function() { ui.hideModal(); reload(); } }, [ _('I saved it') ])
                  ])
                ]);
              }).catch(function(e) {
                ui.addNotification(null, E('p', {}, [ e.message ]), 'error');
              });
            } }, [ _('Generate') ])
          ])
        ]);
      });
      return btn;
    }

    container.appendChild(E('h2', {}, [ _('Agent SSH Keys') ]));
    container.appendChild(E('p', {}, [ _('Keys that let agents log in over SSH without the router password. Only public keys are stored here.') ]));
    container.appendChild(E('div', { 'class': 'cbi-section' }, [
      E('div', { 'class': 'right' }, [ createButton() ]),
      E('div', { 'class': 'alert-message notice' }, [ _('Expired keys are removed by a background check every minute; revoking or expiring a key does not disconnect sessions that are already open.') ])
    ]));

    if (!rows.length) {
      container.appendChild(E('p', {}, [ _('No keys yet.') ]));
      return container;
    }

    container.appendChild(E('table', { 'class': 'table cbi-section-table' }, [
      E('thead', {}, [ E('tr', {}, [
        E('th', {}, [ _('Name / purpose') ]), E('th', {}, [ _('Fingerprint') ]),
        E('th', {}, [ _('Status') ]), E('th', {}, [ _('Created') ]),
        E('th', {}, [ _('Expires') ]), E('th', {}, [ _('Last used') ]),
        E('th', {}, [ _('Actions') ])
      ]) ]),
      E('tbody', {}, rows.map(function(key) {
        return E('tr', {}, [
          E('td', {}, [ key.label || '—' ]),
          E('td', { 'style': 'font-family:monospace;word-break:break-all' }, [ key.fingerprint || '—' ]),
          E('td', {}, [ self.statusBadge(key.status) ]),
          E('td', {}, [ fmt(key.created) ]),
          E('td', {}, [ fmt(key.expires) ]),
          E('td', {}, [ key.last_used ? fmt(key.last_used) : _('Not recorded') ]),
          E('td', {}, [ revokeButton(key) ])
        ]);
      }))
    ]));

    return container;
  },

  handleSave: null,
  handleSaveApply: null,
  handleReset: null
});