import React from 'react';
import { Bell, Search, User } from 'lucide-react';
import './Header.css';

const Header = () => {
    return (
        <header className="header glass-panel">
            <div className="header-search">
                <Search size={18} className="search-icon" />
                <input type="text" placeholder="Search IP, Hash, or Threat ID..." className="search-input" />
            </div>

            <div className="header-actions">
                <div className="action-btn relative">
                    <Bell size={20} />
                    <span className="notification-dot animate-pulse-danger"></span>
                </div>
                <div className="agent-profile">
                    <div className="agent-avatar">
                        <User size={18} />
                    </div>
                    <div className="agent-info">
                        <span className="agent-name mt-1">AXIS-Primary</span>
                        <span className="agent-role">Defense Agent</span>
                    </div>
                </div>
            </div>
        </header>
    );
};

export default Header;
